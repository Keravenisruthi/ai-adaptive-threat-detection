import numpy as np
import pandas as pd

def make_demo_data(n=1200, seed=7):
    rng = np.random.default_rng(seed)
    attack = rng.binomial(1, 0.22, n)
    duration = rng.gamma(2.0, 1.8, n) + attack * rng.gamma(2.0, 3.0, n)
    packets = rng.poisson(35, n) + attack * rng.poisson(110, n)
    bytes_in = rng.lognormal(7.0, 0.7, n) + attack * rng.lognormal(8.2, 0.8, n)
    bytes_out = rng.lognormal(6.8, 0.7, n) + attack * rng.lognormal(8.0, 0.8, n)
    dst_ports = rng.integers(1, 65535, n)
    failed_conn = rng.poisson(1.0, n) + attack * rng.poisson(9.0, n)
    df = pd.DataFrame({
        "Flow Duration": duration,
        "Total Packets": packets,
        "Bytes In": bytes_in,
        "Bytes Out": bytes_out,
        "Destination Port": dst_ports,
        "Failed Connections": failed_conn,
        "Label": np.where(attack == 1, "Attack", "BENIGN")
    })
    return df
