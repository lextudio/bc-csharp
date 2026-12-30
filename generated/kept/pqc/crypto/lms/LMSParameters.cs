using System;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LmsParameters
    {

        /// <summary>Gets the LM sig parameters.</summary>
        // TODO[api] Rename to SigParameters
        public LMSigParameters LMSigParameters => lmSigParam;

        /// <summary>Gets the LM ots parameters.</summary>
        // TODO[api] Rename to OtsParameters
        public LMOtsParameters LMOtsParameters => lmOTSParam;
    }
}
