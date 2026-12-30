using System;
using System.Diagnostics;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;
using Org.BouncyCastle.Math.EC.Multiplier;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Signers
{
    partial class SM2Signer
    {

        /// <inheritdoc/>
        public virtual string AlgorithmName => "SM2Sign";

        /// <inheritdoc/>
        public virtual void BlockUpdate(ReadOnlySpan<byte> input)
        {
            CheckData();

            digest.BlockUpdate(input);
        }

        /// <inheritdoc/>
        public virtual int GetMaxSignatureSize() => encoding.GetMaxEncodingSize(ecParams.N);
    }
}
