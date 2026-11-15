"""Fast connection engine used by discovery and port scanning.

The old way: one thread per port, each thread waiting for its own answer.
The new way: open many connections at once WITHOUT waiting ("non-blocking"),
then ask the operating system a single question: "which of these sockets got
an answer?" (the `selectors` module). One thread can watch hundreds of
connection attempts, so a silent device costs one timeout instead of many.

Each port ends up in one of three states:
  open      - the connection was accepted (a service is listening)
  closed    - the device answered "no" (RST). The device exists, door shut.
  filtered  - no answer before the timeout (firewall, or nobody there)
"""
import errno
import selectors
import socket
import sys
import time

# Error codes that mean "connection is in progress" (Linux / macOS / Windows)
IN_PROGRESS = {errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY, 10035, 10036}
# Error codes that mean "refused" (the device actively said no)
REFUSED = {errno.ECONNREFUSED, 10061}

BATCH = 500  # sockets watched at once per call (Windows' select() allows at most 512)

# ------------------------------------------------------------ VPN-proof routing
# When a VPN is on, the operating system may push traffic for local devices
# into the VPN tunnel. To stop that, every connection to a device on one of our
# local networks is "pinned" to our own address on that network (e.g. the
# Wi-Fi's 192.168.91.35). On Windows this forces the packets out of the Wi-Fi
# adapter, so the scan sees the real local network whatever the VPN does.
LOCAL_NETS = []  # [(ipaddress.IPv4Network, our_ip_on_it)], filled by set_local_networks()


def set_local_networks(nets):
    import ipaddress
    LOCAL_NETS.clear()
    for n in nets:
        if n.get("size", 3) > 2:  # skip VPN point-to-point tunnels
            LOCAL_NETS.append((ipaddress.ip_network(n["network"]), n["ip"]))


def source_for(ip):
    """Our own address on the local network that contains `ip` (or None)."""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return None
    best = None
    for net, mine in LOCAL_NETS:
        if a in net and (best is None or net.prefixlen > best[0].prefixlen):
            best = (net, mine)
    return best[1] if best else None


def source_address(ip):
    """(our_ip, 0) for socket APIs that accept source_address, else None."""
    src = source_for(ip)
    return (src, 0) if src else None


def new_socket(ip):
    """A TCP socket, pinned to the right local adapter when there is one."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    src = source_for(ip)
    if src:
        try:
            s.bind((src, 0))
        except OSError:  # adapter address gone: fall back to normal routing
            pass
    return s


def connect(ip, port, timeout):
    """Like socket.create_connection, but VPN-proof."""
    return socket.create_connection((ip, port), timeout=timeout, source_address=source_address(ip))


def raise_file_limit(target=4096):
    """Linux/macOS limit how many sockets one program may open (often 1024).
    Raise our own soft limit so parallel scanning does not hit it."""
    if sys.platform.startswith("win"):
        return
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        want = min(target, hard) if hard != resource.RLIM_INFINITY else target
        if soft < want:
            resource.setrlimit(resource.RLIMIT_NOFILE, (want, hard))
    except (ImportError, ValueError, OSError):
        pass


def probe(ip, ports, timeout=0.6, stop_on_first=False):
    """Try to connect to many ports of one IP at the same time.

    Returns {port: "open" | "closed" | "filtered"}.
    stop_on_first=True returns as soon as the device answers on any port
    (used by discovery: one answer is enough to prove a device exists).
    """
    result, todo, retries = {}, list(ports), 0
    while todo and retries < 200:
        size = batch_size()
        batch, todo = todo[:size], todo[size:]
        done = _probe_batch(ip, batch, timeout, stop_on_first)
        retry = [p for p, st in done.items() if st == "retry"]  # OS ran out of sockets: try again
        todo = retry + todo
        result.update({p: st for p, st in done.items() if st != "retry"})
        if retry:
            retries += 1
            time.sleep(0.05)
        if stop_on_first and any(s != "filtered" for s in result.values()):
            break
    for p in ports:
        result.setdefault(p, "filtered")
    return result


def probe_parallel(ip, ports, timeout=0.6, workers=None):
    """Large port lists: run several batches at the same time.

    Windows needs this most: when a port is closed, Windows retries the
    connection for about a second before reporting "refused", so ports stay
    pending until the timeout. With 16 batches of 500 in flight, 65,535
    ports take ~9 rounds instead of ~131."""
    from concurrent.futures import ThreadPoolExecutor
    size = batch_size()
    chunks = [ports[i:i + size] for i in range(0, len(ports), size)]
    if len(chunks) <= 1:
        return probe(ip, ports, timeout)
    workers = workers or (16 if sys.platform.startswith("win") else 4)
    result = {}
    with ThreadPoolExecutor(max_workers=min(workers, len(chunks))) as pool:
        for part in pool.map(lambda c: probe(ip, c, timeout), chunks):
            result.update(part)
    return result


def batch_size():
    """Big batches are faster, but every socket counts against the OS limit
    and up to 8 devices are scanned in parallel."""
    if sys.platform.startswith("win"):
        return BATCH
    try:
        import resource
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
        return max(32, min(BATCH, (soft - 64) // 9))
    except (ImportError, ValueError, OSError):
        return 100


def _probe_batch(ip, ports, timeout, stop_on_first):
    sel = selectors.DefaultSelector()
    state = {}
    try:
        for port in ports:
            try:
                s = new_socket(ip)
            except OSError:  # too many open sockets right now
                state[port] = "retry"
                continue
            s.setblocking(False)
            try:
                code = s.connect_ex((ip, port))
            except OSError as err:
                code = err.errno
            if code == 0:
                state[port] = "open"
                s.close()
            elif code in REFUSED:
                state[port] = "closed"
                s.close()
            elif code in IN_PROGRESS:
                sel.register(s, selectors.EVENT_WRITE, port)
            else:  # unreachable network etc.
                state[port] = "filtered"
                s.close()

        deadline = time.monotonic() + timeout
        while sel.get_map():
            if stop_on_first and any(v != "filtered" for v in state.values()):
                break
            left = deadline - time.monotonic()
            if left <= 0:
                break
            for key, _ in sel.select(left):
                s, port = key.fileobj, key.data
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                state[port] = "open" if err == 0 else "closed" if err in REFUSED else "filtered"
                sel.unregister(s)
                s.close()
    finally:
        for key in list(sel.get_map().values()):
            state.setdefault(key.data, "filtered")
            key.fileobj.close()
        sel.close()
    for port in ports:
        state.setdefault(port, "filtered")
    return state
