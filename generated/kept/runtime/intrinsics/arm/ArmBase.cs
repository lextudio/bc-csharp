namespace Org.BouncyCastle.Runtime.Intrinsics.Arm
{
    internal static class ArmBase
    {
        internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.ArmBase.IsSupported;

        internal static class Arm64
        {
            internal static bool IsEnabled => System.Runtime.Intrinsics.Arm.ArmBase.Arm64.IsSupported;
        }
    }
}
