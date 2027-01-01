"""Independent repeat after a threshold excursion. Never replace the primary data."""
from replay import SEC, BIN, OUT, compare, sample, run

if __name__ == '__main__':
    compare()
    for name, binary in [('sec2-steady', SEC/'bin/gateway'), ('arch1-steady', BIN)]:
        run.BIN = binary
        sample.memory(name, 300)
