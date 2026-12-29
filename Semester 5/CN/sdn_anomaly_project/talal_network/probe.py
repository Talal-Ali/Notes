import sys
import time
import urllib.request


def main():
    url, out_path, period = sys.argv[1], sys.argv[2], float(sys.argv[3])
    with open(out_path, "a") as out:
        while True:
            start = time.time()
            try:
                urllib.request.urlopen(url, timeout=2).read()
                ok = 1
            except Exception:
                ok = 0
            out.write(f"{start:.3f} {ok}\n")
            out.flush()
            time.sleep(max(0.0, period - (time.time() - start)))


if __name__ == "__main__":
    main()
