namespace Org.BouncyCastle.Runtime.Intrinsics.Arm
{
    internal static class AdvSimd
    {
        internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.AdvSimd.IsSupported;
    }
}
