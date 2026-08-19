from overseer.data.kdd import FEATURE_COLUMNS
from overseer.features import PROTO_MAP, FlowWindow, build_feature_vector

IDX = {name: i for i, name in enumerate(FEATURE_COLUMNS)}


def test_vector_has_41_kdd_fields():
    window = FlowWindow(proto="tcp", dport=80)
    window.observe(plen=100, is_from_target=False, syn=True, ack=False, rst=False, fin=False,
                    is_syn_no_ack_to_target=True)
    vector = build_feature_vector(window)
    assert len(vector) == len(FEATURE_COLUMNS) == 41
    assert vector[IDX["protocol_type"]] == PROTO_MAP["tcp"]


def test_syn_flood_maxes_out_count_and_serror_rate():
    window = FlowWindow(proto="tcp", dport=80)
    # Tiny packets so src_bytes stays under FLOOD_MAX_SRC_BYTES — a SYN flood is
    # many small SYNs, not a handful of large ones.
    for _ in range(60):
        window.observe(plen=1, is_from_target=False, syn=True, ack=False, rst=False, fin=False,
                        is_syn_no_ack_to_target=True)
    vector = build_feature_vector(window)
    assert vector[IDX["count"]] == 511
    assert vector[IDX["serror_rate"]] == 1.0
    assert vector[IDX["rerror_rate"]] == 0.0


def test_port_scan_shape_via_unique_ports():
    window = FlowWindow(proto="tcp", dport=22)
    window.observe(plen=40, is_from_target=False, syn=True, ack=False, rst=False, fin=False,
                    is_syn_no_ack_to_target=True)
    vector = build_feature_vector(window, unique_ports=20)
    assert vector[IDX["rerror_rate"]] == 0.99
    assert vector[IDX["same_srv_rate"]] == 0.06
    assert vector[IDX["diff_srv_rate"]] == 0.07


def test_root_shell_port_sets_shell_indicators():
    window = FlowWindow(proto="tcp", dport=1524)
    window.observe(plen=100, is_from_target=False, syn=False, ack=True, rst=False, fin=False,
                    is_syn_no_ack_to_target=False)
    vector = build_feature_vector(window)
    assert vector[IDX["root_shell"]] == 1
    assert vector[IDX["num_shells"]] == 1
