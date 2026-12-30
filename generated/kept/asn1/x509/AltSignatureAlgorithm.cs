using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AltSignatureAlgorithm
    {

        /// <summary>Return an <see cref="AltSignatureAlgorithm"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AltSignatureAlgorithm"/>.</returns>
        public static AltSignatureAlgorithm GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AltSignatureAlgorithm(AlgorithmIdentifier.GetTagged(taggedObject, declaredExplicit));
    }
}
