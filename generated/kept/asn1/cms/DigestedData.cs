using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class DigestedData
    {

        /// <summary>Return an <see cref="DigestedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DigestedData"/>.</returns>
        public static DigestedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DigestedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
