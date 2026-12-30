using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class OtherRevocationInfoFormat
    {

        /// <summary>Return an <see cref="OtherRevocationInfoFormat"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherRevocationInfoFormat"/>.</returns>
        public static OtherRevocationInfoFormat GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OtherRevocationInfoFormat(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
