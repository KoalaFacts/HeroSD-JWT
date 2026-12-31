export const METHOD = "Example.Benchmarks.Method(count: 10)";

export function identity(iterations: number): string {
  return `${METHOD} [job:IterationCount=${iterations},LaunchCount=1,WarmupCount=3]`;
}

export function report() {
  return {
    HostEnvironmentInfo: { RuntimeVersion: ".NET 10.0.13" },
    Benchmarks: (
      [
        ["Job-ABCDEF", 10, 100],
        ["ShortRun", 3, 120],
      ] as const
    ).map(([job, n, value]) => ({
      FullName: METHOD,
      DisplayInfo: `Benchmarks.Method: ${job}(IterationCount=${n}, LaunchCount=1, WarmupCount=3) [count=10]`,
      Statistics: { Mean: value, StandardDeviation: 1, N: n },
      Measurements: [{ Nanoseconds: value }],
      Memory: { BytesAllocatedPerOperation: 10 },
    })),
  };
}

export function history() {
  return {
    entries: {
      "Benchmark net10.0": [
        {
          commit: { id: "older" },
          tool: "benchmarkdotnet",
          benches: (
            [
              [10, 100],
              [3, 120],
            ] as const
          ).map(([n, value]) => ({ name: identity(n), value, unit: "ns" })),
        },
      ],
    },
  };
}
