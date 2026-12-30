using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class RsaPublicKeyStructure
    {

        /// <summary>Return an <see cref="RsaPublicKeyStructure"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RsaPublicKeyStructure"/>.</returns>
        public static RsaPublicKeyStructure GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RsaPublicKeyStructure(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
