
import os
import time
import threading
import multiprocessing as mp
from concurrent.futures import ProcessPoolExecutor, as_completed

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


WORKERS = os.cpu_count() or 4

# Worker globals, initialized once per process
_counter = None
_stop_event = None
_lock = None


def initialize_worker(counter, stop_event, lock):
    global _counter, _stop_event, _lock

    _counter = counter
    _stop_event = stop_event
    _lock = lock


def generate_worker():

    while not _stop_event.is_set():

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        modulus = private_key.public_key().public_numbers().n
        modulus_bytes = modulus.to_bytes(256, "big")

        with _counter.get_lock():
            _counter.value += 1

        if modulus_bytes[82:84] == modulus_bytes[84:86]:

            with _lock:

                if _stop_event.is_set():
                    return None

                private_pem = private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                )

                public_pem = private_key.public_key().public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo
                )

                with open("modulus.txt", "w") as f:
                    f.write(modulus_bytes.hex() + "\n")

                with open("privatekey.pem", "wb") as f:
                    f.write(private_pem)

                with open("publickey.pem", "wb") as f:
                    f.write(public_pem)

                _stop_event.set()

                return True

    return None


def main():

    context = mp.get_context("spawn")

    counter = context.Value("Q", 0)
    stop_event = context.Event()
    lock = context.Lock()

    start_time = time.time()

    print("=" * 60)
    print("RSA-2048 CONSTRAINED KEY GENERATOR")
    print("=" * 60)
    print(f"CPU logical cores: {os.cpu_count()}")
    print(f"Workers: {WORKERS}")
    print("Condition: modulus[82:84] == modulus[84:86]")
    print("=" * 60)

    def monitor():

        while not stop_event.is_set():

            time.sleep(2)

            elapsed = time.time() - start_time

            with counter.get_lock():
                total = counter.value

            speed = total / elapsed if elapsed else 0

            eta = max(0, 65536 - total) / speed if speed else 0

            print(
                f"\rAttempts: {total:,} | "
                f"Speed: {speed:.2f} keys/sec | "
                f"Elapsed: {elapsed / 60:.1f} min | "
                f"ETA: {eta / 60:.1f} min",
                end="",
                flush=True
            )

    monitor_thread = threading.Thread(
        target=monitor,
        daemon=True
    )

    monitor_thread.start()

    found = False

    try:

        with ProcessPoolExecutor(
            max_workers=WORKERS,
            mp_context=context,
            initializer=initialize_worker,
            initargs=(counter, stop_event, lock)
        ) as executor:

            futures = [
                executor.submit(generate_worker)
                for _ in range(WORKERS)
            ]

            for future in as_completed(futures):

                if future.result():
                    found = True
                    break

    except KeyboardInterrupt:
        print("\nStopping...")
        stop_event.set()

    finally:
        stop_event.set()
        monitor_thread.join(timeout=3)

    elapsed = time.time() - start_time

    with counter.get_lock():
        total = counter.value

    print("\n\n" + "=" * 60)

    if found:
        print("MATCH FOUND!")
        print("Files saved:")
        print("  modulus.txt")
        print("  privatekey.pem")
        print("  publickey.pem")
    else:
        print("Generation stopped without a match.")

    print(f"Total attempts: {total:,}")
    print(f"Total time: {elapsed / 60:.2f} minutes")
    print(f"Average speed: {total / elapsed:.2f} keys/sec")

    print("=" * 60)


if __name__ == "__main__":
    mp.freeze_support()
    main()
