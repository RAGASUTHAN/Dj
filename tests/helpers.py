from config import Config


class FakeClock:
    def __init__(self):
        self.now = 3_000_000.0

    def __call__(self):
        return self.now


def make_config(tmp_path, **overrides):
    cfg = Config()
    cfg.DATABASE = str(tmp_path / "test.db")
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg
