"""Performance and avalanche effect analysis for SHA-256."""

import random
import statistics
import time

from modules.hashing_module import hash_message


def measure_performance(data, backend, repetitions):
    """Measure average hashing time and throughput."""

    # Warm-up before taking measurements.
    hash_message(data, backend)

    timings = []

    for _ in range(repetitions):
        start = time.perf_counter()

        hash_message(data, backend)

        elapsed = time.perf_counter() - start
        timings.append(elapsed)

    average_time = statistics.mean(timings)

    throughput = (
        len(data) / (1024 * 1024) / average_time
    )

    return average_time, throughput


def benchmark_sha256():
    """Compare library and from-scratch SHA-256."""

    print("\n" + "=" * 78)
    print("SHA-256 PERFORMANCE BENCHMARK")
    print("=" * 78)

    sizes = [
        (64, 100),
        (1024, 100),
        (4096, 50),
        (16384, 20),
        (65536, 10),
        (262144, 5),
    ]

    rng = random.Random(42)

    print(
        f"{'Size (bytes)':>12}"
        f"{'Backend':>12}"
        f"{'Time (ms)':>16}"
        f"{'MiB/s':>16}"
        f"{'Speedup':>16}"
    )

    print("-" * 78)

    for size, repetitions in sizes:
        data = rng.randbytes(size)

        library_hash = hash_message(data, "library")
        scratch_hash = hash_message(data, "scratch")

        # Both backends must produce identical results.
        assert library_hash == scratch_hash

        library_time, library_throughput = measure_performance(
            data, "library", repetitions
        )

        scratch_time, scratch_throughput = measure_performance(
            data, "scratch", repetitions
        )

        speedup = scratch_time / library_time

        print(
            f"{size:>12,}"
            f"{'Library':>12}"
            f"{library_time * 1000:>16.6f}"
            f"{library_throughput:>16.4f}"
            f"{speedup:>15.2f}x"
        )

        print(
            f"{size:>12,}"
            f"{'Scratch':>12}"
            f"{scratch_time * 1000:>16.6f}"
            f"{scratch_throughput:>16.4f}"
            f"{'1.00x':>16}"
        )

        print("-" * 78)


def count_changed_bits(first_digest, second_digest):
    """Count differing bits between two SHA-256 digests."""

    first = int(first_digest, 16)
    second = int(second_digest, 16)

    return (first ^ second).bit_count()


def avalanche_demo():
    """Demonstrate the effect of changing one input bit."""

    original = b"Secure Communication Suite"

    modified = bytearray(original)

    # Flip exactly one bit in the first byte.
    modified[0] ^= 1
    modified = bytes(modified)

    original_hash = hash_message(original)
    modified_hash = hash_message(modified)

    changed_bits = count_changed_bits(
        original_hash,
        modified_hash,
    )

    percentage = changed_bits / 256 * 100

    print("\n" + "=" * 78)
    print("SINGLE-BIT AVALANCHE EFFECT DEMONSTRATION")
    print("=" * 78)

    print(f"Original message : {original!r}")
    print(f"Modified message : {modified!r}")
    print("Input bits changed: 1")

    print(f"\nOriginal SHA-256 : {original_hash}")
    print(f"Modified SHA-256 : {modified_hash}")

    print(f"\nOutput bits changed: {changed_bits}/256")
    print(f"Avalanche effect   : {percentage:.2f}%")


def avalanche_analysis(trials=1000):
    """Measure avalanche behavior over multiple inputs."""

    rng = random.Random(42)
    results = []

    for _ in range(trials):
        original = rng.randbytes(32)

        modified = bytearray(original)

        byte_index = rng.randrange(len(modified))
        bit_index = rng.randrange(8)

        # Change exactly one input bit.
        modified[byte_index] ^= 1 << bit_index

        original_hash = hash_message(original)
        modified_hash = hash_message(bytes(modified))

        changed_bits = count_changed_bits(
            original_hash,
            modified_hash,
        )

        results.append(changed_bits)

    average = statistics.mean(results)
    deviation = statistics.pstdev(results)

    print("\n" + "=" * 78)
    print("SHA-256 STATISTICAL AVALANCHE ANALYSIS")
    print("=" * 78)

    print(f"Number of trials      : {trials}")
    print(f"Digest size           : 256 bits")
    print(f"Input bits changed    : 1 per trial")
    print(f"Minimum changed bits  : {min(results)}")
    print(f"Maximum changed bits  : {max(results)}")
    print(f"Average changed bits  : {average:.2f}")
    print(f"Standard deviation    : {deviation:.2f} bits")
    print(f"Average avalanche     : {average / 256 * 100:.2f}%")
    print("Ideal average         : 50.00%")


if __name__ == "__main__":
    benchmark_sha256()
    avalanche_demo()
    avalanche_analysis()
