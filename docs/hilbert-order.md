# Hilbert order for the flat word index: measured

Measured on 2026-12-11.
Machine: 11th Gen Intel(R) Core(TM) i7-11700T @ 1.40GHz, 16 logical cores, 63.7 GiB RAM, win32 10.0.26300, Bun 1.4.4.
Timings depend on the machine.

## What was tried

`FlatWordIndex.nearest` scores every word (an exact linear scan). Two
independent changes were measured:

- **Order** (`FlatWordIndex.build(words, { order: "hilbert" })`): words are
  stored sorted along a Hilbert curve through a 6-number point per word (its
  first 5 characters' alphabet positions, which follow stroke order, and its
  length), so words that score alike sit side by side.
- **Blocks** (`blockSize`, default 256 with Hilbert order): every
  256 consecutive words form a block that remembers which letters
  occur at each position and which lengths occur. For a query this gives an
  exact upper bound on the best score any word in the block can reach.
  Blocks are visited best bound first; once the top k is full, a block whose
  bound is strictly worse than the k-th best is skipped without scoring.

The bound is provably sound (see `src/services/flat/BlockBounds.ts`), and
every answer of every case below was checked identical to the default
index: same words, same order, same scores. Ordering never changes results.

"Skipped" is the share of words never scored, averaged over queries.
Queries are words drawn from the list. Latency is per query, after
10 warm-up queries per case; queries run round-robin over the cases so
machine noise hits every case alike. Build is the median of 3 builds.

## words_alpha.txt (real): 370,089 words, 200 queries

### Query latency and work skipped

| Case                             | k=1 median | k=1 p95   | k=1 skipped | k=10 median | k=10 p95  | k=10 skipped | k=1000 median | k=1000 p95 | k=1000 skipped |
| -------------------------------- | ---------- | --------- | ----------- | ----------- | --------- | ------------ | ------------- | ---------- | -------------- |
| insertion, linear scan (default) | 23.778 ms  | 49.487 ms | 0%          | 21.188 ms   | 31.463 ms | 0%           | 18.504 ms     | 24.176 ms  | 0%             |
| insertion + blocks               | 1.868 ms   | 4.445 ms  | 99.86%      | 10.562 ms   | 26.332 ms | 54.56%       | 17.288 ms     | 25.468 ms  | 11.56%         |
| shuffled, linear scan            | 24.053 ms  | 46.425 ms | 0%          | 22.656 ms   | 33.822 ms | 0%           | 18.986 ms     | 27.184 ms  | 0%             |
| shuffled + blocks                | 21.041 ms  | 43.74 ms  | 16.65%      | 23.135 ms   | 39.633 ms | 0.45%        | 19.648 ms     | 24.278 ms  | 0.24%          |
| hilbert, linear scan             | 22.897 ms  | 41.072 ms | 0%          | 20.88 ms    | 30.832 ms | 0%           | 28.589 ms     | 42.606 ms  | 0%             |
| hilbert + blocks                 | 1.382 ms   | 3.109 ms  | 99.85%      | 3.491 ms    | 5.971 ms  | 88.61%       | 6.831 ms      | 9.113 ms   | 81.26%         |

### Build, memory, size

| Case                             | Build     | Words held | Block bounds | Sealed file | gzip of positions | Speed-up k=1 / 10 / 1000 |
| -------------------------------- | --------- | ---------- | ------------ | ----------- | ----------------- | ------------------------ |
| insertion, linear scan (default) | 1217.1 ms | 4.74 MiB   | -            | 3.54 MiB    | 1.24 MiB          | 1× / 1× / 1×             |
| insertion + blocks               | 1395.2 ms | 4.74 MiB   | 0.14 MiB     | 3.54 MiB    | 1.24 MiB          | 12.73× / 2.01× / 1.07×   |
| shuffled, linear scan            | 1479.4 ms | 4.74 MiB   | -            | 3.54 MiB    | 1.89 MiB          | 0.99× / 0.94× / 0.97×    |
| shuffled + blocks                | 1442.2 ms | 4.74 MiB   | 0.14 MiB     | 3.54 MiB    | 1.89 MiB          | 1.13× / 0.92× / 0.94×    |
| hilbert, linear scan             | 2085.3 ms | 4.74 MiB   | -            | 3.54 MiB    | 1.32 MiB          | 1.04× / 1.01× / 0.65×    |
| hilbert + blocks                 | 1895.6 ms | 4.74 MiB   | 0.14 MiB     | 3.54 MiB    | 1.32 MiB          | 17.21× / 6.07× / 2.71×   |

## synthetic (real words with 1-2 letters changed): 1,452,043 words, 200 queries

### Query latency and work skipped

| Case                             | k=1 median | k=1 p95   | k=1 skipped | k=10 median | k=10 p95  | k=10 skipped | k=1000 median | k=1000 p95 | k=1000 skipped |
| -------------------------------- | ---------- | --------- | ----------- | ----------- | --------- | ------------ | ------------- | ---------- | -------------- |
| insertion, linear scan (default) | 45.754 ms  | 58.179 ms | 0%          | 48.011 ms   | 56.701 ms | 0%           | 58.599 ms     | 78.294 ms  | 0%             |
| insertion + blocks               | 13.085 ms  | 16.541 ms | 82.86%      | 46.568 ms   | 59.599 ms | 16.87%       | 63.371 ms     | 87.683 ms  | 5.39%          |
| shuffled, linear scan            | 46.437 ms  | 55.512 ms | 0%          | 48.611 ms   | 57.293 ms | 0%           | 59.403 ms     | 86.507 ms  | 0%             |
| shuffled + blocks                | 43.916 ms  | 56.568 ms | 21.07%      | 54.676 ms   | 66.784 ms | 0.03%        | 65.442 ms     | 95.034 ms  | 0.02%          |
| hilbert, linear scan             | 40.842 ms  | 47.544 ms | 0%          | 42.992 ms   | 54.278 ms | 0%           | 72.26 ms      | 109.813 ms | 0%             |
| hilbert + blocks                 | 3.051 ms   | 3.902 ms  | 99.96%      | 7.374 ms    | 9.947 ms  | 91.7%        | 15.686 ms     | 24.729 ms  | 85.58%         |

### Build, memory, size

| Case                             | Build     | Words held | Block bounds | Sealed file | gzip of positions | Speed-up k=1 / 10 / 1000 |
| -------------------------------- | --------- | ---------- | ------------ | ----------- | ----------------- | ------------------------ |
| insertion, linear scan (default) | 2786 ms   | 19.13 MiB  | -            | 14.42 MiB   | 6.57 MiB          | 1× / 1× / 1×             |
| insertion + blocks               | 2785.1 ms | 19.13 MiB  | 0.54 MiB     | 14.42 MiB   | 6.57 MiB          | 3.5× / 1.03× / 0.92×     |
| shuffled, linear scan            | 3105 ms   | 19.13 MiB  | -            | 14.42 MiB   | 8.41 MiB          | 0.99× / 0.99× / 0.99×    |
| shuffled + blocks                | 3239.5 ms | 19.13 MiB  | 0.54 MiB     | 14.42 MiB   | 8.41 MiB          | 1.04× / 0.88× / 0.9×     |
| hilbert, linear scan             | 4508.7 ms | 19.13 MiB  | -            | 14.42 MiB   | 5.85 MiB          | 1.12× / 1.12× / 0.81×    |
| hilbert + blocks                 | 4434.4 ms | 19.13 MiB  | 0.54 MiB     | 14.42 MiB   | 5.85 MiB          | 15× / 6.51× / 3.74×      |

## Reading the numbers

- **Order alone does not speed up the linear scan.** It does the same work
  in a different order. One real cost shows at k=1000: in Hilbert order
  without blocks, similar words arrive in runs, so the top-k heap is
  replaced more often and the scan gets slower. Use Hilbert order with
  blocks, not alone.
- **Blocks need clustering to pay off.** With a random (shuffled) order,
  each block holds almost every letter at every position, so the bounds are
  loose and almost nothing is skipped; computing the bounds then makes the
  search slower than the plain scan. The real list is already alphabetical,
  which clusters by first letters, so blocks help it somewhat; Hilbert order
  clusters on all leading positions and the length at once and skips the
  most.
- **Cost:** Hilbert order adds a sort to the build, and the block bounds
  take extra memory (shown above), rebuilt from the word order when a sealed
  file is opened (`index.withBlocks(n)`); the sealed file format is
  unchanged.
- **Sealed size does not change** with order: the file stores the same
  words with the same lengths and is encrypted, so it cannot be compressed.
  The "gzip of positions" column shows what ordering would give if the
  plain positions were compressed (not part of the format).
