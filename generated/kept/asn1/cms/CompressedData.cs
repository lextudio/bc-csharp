using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class CompressedData
    {

        /// <summary>Return an <see cref="CompressedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CompressedData"/>.</returns>
        public static CompressedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new CompressedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
