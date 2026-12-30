using System;
using System.IO;

using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.IO;

namespace Org.BouncyCastle.Pqc.Crypto.Lms
{
    partial class LMOtsSignature
    {

        /// <summary>Return the c.</summary>
        public byte[] GetC() => Arrays.Clone(C_);

        /// <summary>Return the y.</summary>
        public byte[] GetY() => Arrays.Clone(y);

        /// <summary>Gets the param type.</summary>
        public LMOtsParameters ParamType => type;
    }
}
