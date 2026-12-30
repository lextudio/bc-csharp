using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class OriginatorPublicKey
    {

        /// <summary>Return an <see cref="OriginatorPublicKey"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OriginatorPublicKey"/>.</returns>
        public static OriginatorPublicKey GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OriginatorPublicKey(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
