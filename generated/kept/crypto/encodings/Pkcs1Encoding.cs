using System;
using System.Threading;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Encodings
{
    partial class Pkcs1Encoding
    {

        private static bool NotStrict()
        {
            //return Properties.GetBoolean(Properties.Pkcs1NotStrict, false);

            if (Properties.TryGetBoolean(Properties.Pkcs1NotStrict, out var notStrict))
                return notStrict;

            return !StrictLengthEnabled;
        }

        private const int HeaderLength = 10;

        /**
         * The same effect can be achieved by setting the static property directly
         * <p>
         * The static property is checked during construction of the encoding object, it is set to
         * true by default.
         * </p>
         */
        [Obsolete("Use 'Properties.Pkcs1NotStrict' instead")]
        public static bool StrictLengthEnabled
        {
            get { return Convert.ToBoolean(Interlocked.Read(ref m_strictLengthEnabled)); }
            set { Interlocked.Exchange(ref m_strictLengthEnabled, Convert.ToInt64(value)); }
        }

        private static long m_strictLengthEnabled = 0;

        /// <inheritdoc/>
        public string AlgorithmName => engine.AlgorithmName + "/PKCS1Padding";

        private static int GetReducedBlockSize(int blockSize) => blockSize - HeaderLength;
    }
}
