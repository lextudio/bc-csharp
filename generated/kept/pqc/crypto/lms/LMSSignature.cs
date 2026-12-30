using System;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LmsSignature
    {

        /// <summary>Gets the sig parameters.</summary>
        public LMSigParameters SigParameters => parameter;
    }
}
