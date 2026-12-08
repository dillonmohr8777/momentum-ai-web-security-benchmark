from check_spf_lookups import count_spf_lookups


def test_recursive_spf_overflow():
    tree = {
        "example.test": ("ok", ["v=spf1 include:a.test include:b.test a mx ~all"]),
        "a.test": ("ok", ["v=spf1 include:c.test include:d.test include:e.test ~all"]),
        "b.test": ("ok", ["v=spf1 include:f.test include:g.test include:h.test include:i.test ~all"]),
    }
    res = count_spf_lookups("example.test", resolver=lambda d: tree.get(d, ("ok", ["v=spf1 ip4:1.2.3.4 ~all"])))
    assert res["recursive_lookups"] == 11
    assert res["permerror_over_10"] is True
