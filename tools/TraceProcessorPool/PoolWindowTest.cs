using System;
using System.Linq;
using System.Web.Script.Serialization;

internal static class PoolWindowTest
{
    private static readonly Guid Unit = new Guid("feae1ffc-b244-4078-96ad-8fb7ec99f895");

    private static void Check(bool value)
    {
        if (!value) throw new Exception("Pool window control failed");
    }

    private static PoolWindow Window()
    {
        var w = new PoolWindow();
        Check(w.Add(1, 10, Guid.Empty) == null);
        for (int i = 0; i < 4; ++i)
        {
            Check(w.Add(2, 15 + i * 10, Unit) == null);
            Check(w.Add(i == 0 ? 3 : 4, 20 + i * 10, Guid.Empty) == null);
        }
        Check(w.Add(5, 60, Guid.Empty) == null && w.Add(6, 70, Guid.Empty) == null);
        return w;
    }

    private static T Field<T>(object row, string name)
    {
        return (T)row.GetType().GetProperty(name).GetValue(row, null);
    }

    private static void Main(string[] args)
    {
        if (args.Length == 2 && args[0] == "--project-age")
        {
            var json = new JavaScriptSerializer();
            var work = Window().ConvertCuts(t => t * 1000000);
            var cohort = new PoolCohorts(work, true, Int32.Parse(args[1]));
            foreach (var life in json.Deserialize<long?[][]>(Console.In.ReadToEnd()))
                cohort.Record(life[0].Value, life[1], life[2].Value);
            Console.WriteLine(json.Serialize(new { selected_group = cohort.Report("Test", 0, true),
                releases_by_birth_round = cohort.ReleasesByBirthRound(), age_by_birth_round = cohort.Ages }));
            return;
        }
        if (args.SequenceEqual(new[] { "--project-diagnosis" }))
        {
            var json = new JavaScriptSerializer();
            var work = Window().ConvertCuts(t => t * 1000000);
            var cohort = new PoolCohorts(work, true);
            foreach (var life in json.Deserialize<long?[][]>(Console.In.ReadToEnd()))
                cohort.Record(life[0].Value * 1000000, life[1] * 1000000, life[2].Value);
            Console.WriteLine(json.Serialize(new { selected_group = cohort.Report("Test", 0, true),
                releases_by_birth_round = cohort.ReleasesByBirthRound() }));
            return;
        }
        Check(args.Length == 0);
        var w = Window();
        Check(w.Coverage(1000, 30, 10) == null && w.Coverage(1000, 31, 10) == "steady_window_too_short");
        Check(w.Coverage(1000, 30, 11) == "followup_too_short" && w.AtBoundary(30));
        Check(w.ConvertCuts(t => t/100) == null && w.ConvertCuts(t => t*100-600).Cuts[2] == 3400);
        var retained = new PoolCohorts(w);
        retained.Record(12, 55, 30);
        retained.Record(22, null, 20); retained.Record(32, null, 21); retained.Record(42, null, 22);
        retained.Record(23, 63, 5); retained.Record(34, 76, 7); retained.Record(48, 49, 3);
        var row = retained.Report("test", 0, true);
        Check(Field<string>(row, "finding") == "repeated_retention_candidate");
        Check(Field<PoolTotal[]>(row, "outstanding_at_round_end").Select(x => x.bytes).SequenceEqual(new long[] {30,55,83,105}));
        Check(Field<PoolTotal>(row, "freed_by_last_round").bytes == 3 && Field<PoolTotal>(row, "freed_during_cleanup").bytes == 30 &&
              Field<PoolTotal>(row, "freed_during_followup").bytes == 5 && Field<PoolTotal>(row, "freed_later_in_trace").bytes == 7 &&
              Field<PoolTotal>(row, "no_observed_free").bytes == 63);
        Check(Field<string>(retained.Report("test", 0, false), "finding") == "insufficient_coverage");
        var cache = new PoolCohorts(w);
        cache.Record(12, 61, 50);
        for (int i = 0; i < 3; ++i) cache.Record(22 + i*10, 25 + i*10, 200);
        Check(Field<string>(cache.Report("test", 0, true), "finding") == "warmup_plateau");
        var late = new PoolCohorts(w);
        for (int i = 0; i < 3; ++i) late.Record(22 + i*10, 80 + i, 100);
        Check(Field<string>(late.Report("test", 0, true), "finding") == "all_observed_freed");
        var mismatch = new PoolWindow();
        Check(mismatch.Add(1, 10, Guid.Empty) == null && mismatch.Add(2, 12, Unit) == null && mismatch.Add(3, 13, Guid.Empty) == null);
        Check(mismatch.Add(2, 14, new Guid("21ff2f66-d00f-4ade-9cfd-dfc10a8bc102")) == null &&
              mismatch.Add(4, 15, Guid.Empty) == "different_workload");
        Check(Window().Add(2, 80, Unit) == "marker_order_or_identity");
        Console.WriteLine("Retention, cache plateau, late frees, cutoff durations and unequal work verified.");
    }
}
