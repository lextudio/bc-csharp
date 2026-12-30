using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class OriginatorInfo
    {

        /// <summary>Return an <see cref="OriginatorInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OriginatorInfo"/>.</returns>
        public static OriginatorInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new OriginatorInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
