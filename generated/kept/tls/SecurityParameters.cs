using System.Collections.Generic;

using Org.BouncyCastle.Tls.Crypto;

namespace Org.BouncyCastle.Tls
{
    partial class SecurityParameters
    {

        /// <summary>Gets the prf algorithm.</summary>
        public int PrfAlgorithm
        {
            get { return prfAlgorithm; }
        }
    }
}
