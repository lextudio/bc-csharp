using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto.Utilities;

namespace Org.BouncyCastle.Math.Raw
{
    partial class Nat448
    {

        public static void Copy64(ReadOnlySpan<ulong> x, Span<ulong> z)
        {
            z[0] = x[0];
            z[1] = x[1];
            z[2] = x[2];
            z[3] = x[3];
            z[4] = x[4];
            z[5] = x[5];
            z[6] = x[6];
        }

        public static bool IsZero64(ReadOnlySpan<ulong> x)
        {
            for (int i = 0; i < 7; ++i)
            {
                if (x[i] != 0UL)
                {
                    return false;
                }
            }
            return true;
        }

        public static void Mul(ReadOnlySpan<uint> x, ReadOnlySpan<uint> y, Span<uint> zz)
        {
            Nat224.Mul(x, y, zz);
            Nat224.Mul(x[7..], y[7..], zz[14..]);

            uint c21 = Nat224.AddToEachOther(zz[7..], zz[14..]);
            uint c14 = c21 + Nat224.AddTo(zz, zz[7..], 0U);
            c21 += Nat224.AddTo(zz[21..], zz[14..], c14);

            Span<uint> dx = stackalloc uint[7];
            Span<uint> dy = stackalloc uint[7];
            bool neg = Nat224.Diff(x[7..], x, dx) != Nat224.Diff(y[7..], y, dy);

            Span<uint> tt = stackalloc uint[14];
            Nat224.Mul(dx, dy, tt);

            c21 += neg ? Nat.AddTo(14, tt, zz[7..]) : (uint)Nat.SubFrom(14, tt, zz[7..]);
            Nat.AddWordAt(28, c21, zz, 21);
        }

        public static void Square(ReadOnlySpan<uint> x, Span<uint> zz)
        {
            Nat224.Square(x, zz);
            Nat224.Square(x[7..], zz[14..]);

            uint c21 = Nat224.AddToEachOther(zz[7..], zz[14..]);
            uint c14 = c21 + Nat224.AddTo(zz, zz[7..], 0U);
            c21 += Nat224.AddTo(zz[21..], zz[14..], c14);

            Span<uint> dx = stackalloc uint[7];
            Nat224.Diff(x[7..], x, dx);

            Span<uint> tt = stackalloc uint[14];
            Nat224.Square(dx, tt);

            c21 += (uint)Nat.SubFrom(14, tt, zz[7..]);
            Nat.AddWordAt(28, c21, zz, 21);
        }
    }
}
