using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Fpe
{
    partial class FpeEngine
    {

        /// <summary>Determine whether the given boolean property is set to true.</summary>
        /// <param name="propName">The name of the property.</param>
        /// <returns>true if the property is set to true, false otherwise.</returns>
        protected static bool IsOverrideSet(string propName) => Properties.GetBoolean(propName, false);
    }
}
