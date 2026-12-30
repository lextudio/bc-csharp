using System;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Pqc.Crypto.Frodo
{
    partial class FrodoParameters
: ICipherParameters
    {

        /// <summary>The <c>frodokem19888r3</c> parameter set.</summary>
        [Obsolete("Use 'frodokem640aes' instead")]
        public static FrodoParameters frodokem19888r3 = frodokem640aes;
        /// <summary>The <c>frodokem19888shaker3</c> parameter set.</summary>
        [Obsolete("Use 'frodokem640shake' instead")]
        public static FrodoParameters frodokem19888shaker3 = frodokem640shake;

        /// <summary>The <c>frodokem31296r3</c> parameter set.</summary>
        [Obsolete("Use 'frodokem976aes' instead")]
        public static FrodoParameters frodokem31296r3 = frodokem976aes;
        /// <summary>The <c>frodokem31296shaker3</c> parameter set.</summary>
        [Obsolete("Use 'frodokem976shake' instead")]
        public static FrodoParameters frodokem31296shaker3 = frodokem976shake;

        /// <summary>The <c>frodokem43088r3</c> parameter set.</summary>
        [Obsolete("Use 'frodokem1344aes' instead")]
        public static FrodoParameters frodokem43088r3 = frodokem1344aes;
        /// <summary>The <c>frodokem43088shaker3</c> parameter set.</summary>
        [Obsolete("Use 'frodokem1344shake' instead")]
        public static FrodoParameters frodokem43088shaker3 = frodokem1344shake;

        /// <summary>Gets the default key size.</summary>
        public int DefaultKeySize => defaultKeySize;
    }
}
