using System;

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Agreement
{
    partial class DHStandardGroups
    {

        private static DHParameters FromPG(string hexP, string hexG)
        {
            return new DHParameters(FromHex(hexP), FromHex(hexG));
        }
    }
}
