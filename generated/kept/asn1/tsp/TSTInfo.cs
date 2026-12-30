using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Tsp
{
    partial class TstInfo
    {

        /// <summary>Return an <see cref="TstInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TstInfo"/>.</returns>
        public static TstInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TstInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="TstInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="TstInfo"/>.</returns>
        public static TstInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new TstInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
