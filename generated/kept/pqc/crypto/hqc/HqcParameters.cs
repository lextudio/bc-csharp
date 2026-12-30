using Org.BouncyCastle.Crypto;

namespace Org.BouncyCastle.Pqc.Crypto.Hqc
{
    partial class HqcParameters
: ICipherParameters
    {

        internal int SaltSizeBytes => 16;

        internal int NBytes => (n + 7) / 8;

        internal int N1N2Bytes => (n1 * n2 + 7) / 8;

        internal HqcEngine Engine => engine;

        /// <inheritdoc/>
        public override string ToString() => Name;
    }
}
