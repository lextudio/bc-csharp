using System;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using AdvSimd = System.Runtime.Intrinsics.Arm.AdvSimd;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math.Raw;

namespace Org.BouncyCastle.Crypto.Modes.Gcm
{
    partial class GcmUtilities
    {

        internal static void Xor(Span<byte> x, ReadOnlySpan<byte> y)
        {
            int i = 0;
            do
            {
                x[i] ^= y[i]; ++i;
                x[i] ^= y[i]; ++i;
                x[i] ^= y[i]; ++i;
                x[i] ^= y[i]; ++i;
            }
            while (i < 16);
        }
    }
}
