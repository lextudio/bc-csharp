using System;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class CryptoInfos
    {

        /// <summary>Return an <see cref="CryptoInfos"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CryptoInfos"/>.</returns>
        public static CryptoInfos GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CryptoInfos(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
