using System;
using System.Runtime.Intrinsics.X86;

namespace Org.BouncyCastle.Crypto.Modes.Gcm
{
    partial class BasicGcmMultiplier
    {
        internal static bool IsHardwareAccelerated =>
            Org.BouncyCastle.Runtime.Intrinsics.X86.Pclmulqdq.IsEnabled ||
            Org.BouncyCastle.Runtime.Intrinsics.Arm.Aes.IsEnabled;
    }
}
