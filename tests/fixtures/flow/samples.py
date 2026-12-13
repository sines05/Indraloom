"""Fixtures for F04 CFG, dominators, def-use, and PDG slicing tests."""


def save(item):
    return item


def timeout_skips_save(timed_out, payload):
    if timed_out:
        return "timeout"
    save(payload)
    return "saved"


def finally_cleanup(res, fail_now):
    try:
        if fail_now:
            raise ValueError("boom")
        save(res)
    finally:
        res.close()
    return "done"


def bounded_retry(attempts, client):
    for i in range(attempts):
        try:
            return client.post(i)
        except TimeoutError:
            if i == attempts - 1:
                raise
    return None


def unknown_dynamic_dispatch(fn, x):
    return fn(x)
