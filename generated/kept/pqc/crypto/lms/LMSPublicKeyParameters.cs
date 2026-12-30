using System;
using System.IO;

using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LmsPublicKeyParameters
    {

        internal static LmsPublicKeyParameters Parse(BinaryReader binaryReader)
        {
            LMSigParameters sigParameter = LMSigParameters.ParseByID(binaryReader);
            LMOtsParameters otsParameter = LMOtsParameters.ParseByID(binaryReader);

            byte[] I = BinaryReaders.ReadBytesFully(binaryReader, 16);

            byte[] T1 = BinaryReaders.ReadBytesFully(binaryReader, sigParameter.M);

            return new LmsPublicKeyParameters(LmsParameters.Create(sigParameter, otsParameter), T1, I);
        }

        internal static LmsPublicKeyParameters Parse(byte[] buf, int off, int len) =>
            BinaryReaders.Parse(Parse, buf, off, len, "LMS public key");

        /// <summary>Return the sig parameters.</summary>
        // TODO[api] Remove at promotion
        public LMSigParameters GetSigParameters() => SigParameters;

        /// <summary>Return the ots parameters.</summary>
        // TODO[api] Remove at promotion
        public LMOtsParameters GetOtsParameters() => OtsParameters;

        /// <summary>Return the lms parameters.</summary>
        // TODO[api] Remove at promotion
        public LmsParameters GetLmsParameters() => lmsParameters;

        internal LmsContext GenerateOtsContext(LmsSignature signature)
        {
            // RFC 8554 sec. 5.4.2: the signature's LMS typecode must be the public key's (step 2g) and its leaf
            // number must lie within the tree (step 2i). Otherwise the verification takes h and the hash function
            // from the signature rather than the key, and node_num walks outside the tree; neither is a forgery
            // by itself, since T1 still has to match, but both are refused up front.
            if (signature.SigParameters.ID != SigParameters.ID)
                throw new ArgumentException("lms type from lms signature does not match the public key's lms type");
            if (signature.Q < 0 || signature.Q >= (1 << SigParameters.H))
                throw new ArgumentException("lms leaf number q from lms signature is outside the tree");

            int ots_typecode = GetOtsParameters().ID;
            if (signature.OtsSignature.ParamType.ID != ots_typecode)
            {
                throw new ArgumentException("ots type from lsm signature does not match ots" +
                    " signature type from embedded ots signature");
            }

            var otsParameters = LMOtsParameters.GetParametersByID(ots_typecode);
            var otsPublicKey = new LMOtsPublicKey(otsParameters, I, signature.Q, k: null);
            return otsPublicKey.CreateOtsContext(signature);
        }
    }
}
