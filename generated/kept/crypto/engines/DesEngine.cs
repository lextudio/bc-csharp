using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Engines
{
    partial class DesEngine
    {

        /// <summary>Return the working key.</summary>
        public virtual int[] WorkingKey {
        	get {
	            return workingKey;
	        }
        }
    }
}
