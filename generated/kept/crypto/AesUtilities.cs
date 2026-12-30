using Org.BouncyCastle.Crypto.Engines;

namespace Org.BouncyCastle.Crypto
{
    /// <summary>Utility methods for creating AES engines, using hardware acceleration where it is available.</summary>
    public static class AesUtilities
    {
        /// <summary>
        /// Create an AES engine, choosing a hardware-accelerated implementation when one is available.
        /// </summary>
        /// <returns>A new AES block cipher engine.</returns>
        public static IBlockCipher CreateEngine()
        {
            if (AesEngine_X86.IsSupported)
                return new AesEngine_X86();
            if (AesEngine_Arm.IsSupported)
                return new AesEngine_Arm();

            return new AesEngine();
        }

        /// <summary>Gets a value indicating whether this is hardware accelerated.</summary>
        public static bool IsHardwareAccelerated => AesEngine_X86.IsSupported || AesEngine_Arm.IsSupported;
    }
}
