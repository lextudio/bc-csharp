using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Pqc.Crypto.SphincsPlus
{
    partial class SphincsPlusParameters
    {

        /// <summary>
        /// The SPHINCS+ parameter set using SHA-256 at security level 128 bits, fast (f), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters sha2_128f_simple = new SphincsPlusParameters(
            0x010201, "sha2-128f-simple", new Sha2EngineProvider(false, 16, 16, 22, 6, 33, 66));
        /// <summary>
        /// The SPHINCS+ parameter set using SHA-256 at security level 128 bits, small (s), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters sha2_128s_simple = new SphincsPlusParameters(
            0x010202, "sha2-128s-simple", new Sha2EngineProvider(false, 16, 16, 7, 12, 14, 63));

        /// <summary>
        /// The SPHINCS+ parameter set using SHA-256 at security level 192 bits, fast (f), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters sha2_192f_simple = new SphincsPlusParameters(
            0x010203, "sha2-192f-simple", new Sha2EngineProvider(false, 24, 16, 22, 8, 33, 66));
        /// <summary>
        /// The SPHINCS+ parameter set using SHA-256 at security level 192 bits, small (s), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters sha2_192s_simple = new SphincsPlusParameters(
            0x010204, "sha2-192s-simple", new Sha2EngineProvider(false, 24, 16, 7, 14, 17, 63));

        /// <summary>
        /// The SPHINCS+ parameter set using SHA-256 at security level 256 bits, fast (f), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters sha2_256f_simple = new SphincsPlusParameters(
            0x010205, "sha2-256f-simple", new Sha2EngineProvider(false, 32, 16, 17, 9, 35, 68));
        /// <summary>
        /// The SPHINCS+ parameter set using SHA-256 at security level 256 bits, small (s), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters sha2_256s_simple = new SphincsPlusParameters(
            0x010206, "sha2-256s-simple", new Sha2EngineProvider(false, 32, 16, 8, 14, 22, 64));

        /// <summary>
        /// The SPHINCS+ parameter set using SHAKE256 at security level 128 bits, fast (f), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters shake_128f_simple = new SphincsPlusParameters(
            0x020201, "shake-128f-simple", new Shake256EngineProvider(false, 16, 16, 22, 6, 33, 66));
        /// <summary>
        /// The SPHINCS+ parameter set using SHAKE256 at security level 128 bits, small (s), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters shake_128s_simple = new SphincsPlusParameters(
            0x020202, "shake-128s-simple", new Shake256EngineProvider(false, 16, 16, 7, 12, 14, 63));

        /// <summary>
        /// The SPHINCS+ parameter set using SHAKE256 at security level 192 bits, fast (f), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters shake_192f_simple = new SphincsPlusParameters(
            0x020203, "shake-192f-simple", new Shake256EngineProvider(false, 24, 16, 22, 8, 33, 66));
        /// <summary>
        /// The SPHINCS+ parameter set using SHAKE256 at security level 192 bits, small (s), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters shake_192s_simple = new SphincsPlusParameters(
            0x020204, "shake-192s-simple", new Shake256EngineProvider(false, 24, 16, 7, 14, 17, 63));

        /// <summary>
        /// The SPHINCS+ parameter set using SHAKE256 at security level 256 bits, fast (f), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters shake_256f_simple = new SphincsPlusParameters(
            0x020205, "shake-256f-simple", new Shake256EngineProvider(false, 32, 16, 17, 9, 35, 68));
        /// <summary>
        /// The SPHINCS+ parameter set using SHAKE256 at security level 256 bits, small (s), with the simple tweakable
        /// hash.
        /// </summary>
        public static readonly SphincsPlusParameters shake_256s_simple = new SphincsPlusParameters(
            0x020206, "shake-256s-simple", new Shake256EngineProvider(false, 32, 16, 8, 14, 22, 64));
    }
}
