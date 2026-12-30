using System.Diagnostics;
using System.Runtime.CompilerServices;

namespace Org.BouncyCastle.Math.Raw
{
    partial class Bits
    {

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void BitPermuteStep2(ref uint hi, ref uint lo, uint m, int s)
        {
            // NOTE: Unsafe is an out-of-band package for .NET Standard, so it is unavailable to those targets.
            Debug.Assert((m << s) >> s == m);

            uint t = ((lo >> s) ^ hi) & m;
            lo ^= t << s;
            hi ^= t;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static void BitPermuteStep2(ref ulong hi, ref ulong lo, ulong m, int s)
        {
            Debug.Assert((m << s) >> s == m);

            ulong t = ((lo >> s) ^ hi) & m;
            lo ^= t << s;
            hi ^= t;
        }
    }
}
