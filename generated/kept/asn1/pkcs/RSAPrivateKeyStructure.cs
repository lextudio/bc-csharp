using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Pkcs
{
    partial class RsaPrivateKeyStructure
    {

        /// <summary>Return an <see cref="RsaPrivateKeyStructure"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RsaPrivateKeyStructure"/>.</returns>
        public static RsaPrivateKeyStructure GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RsaPrivateKeyStructure(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
