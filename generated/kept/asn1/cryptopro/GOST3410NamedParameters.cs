using System;
using System.Collections.Generic;

using Org.BouncyCastle.Math;
using Org.BouncyCastle.Utilities.Collections;

namespace Org.BouncyCastle.Asn1.CryptoPro
{
    partial class Gost3410NamedParameters
    {
        private static readonly Dictionary<DerObjectIdentifier, Gost3410ParamSetParameters> parameters =
            new Dictionary<DerObjectIdentifier, Gost3410ParamSetParameters>();
    }
}
