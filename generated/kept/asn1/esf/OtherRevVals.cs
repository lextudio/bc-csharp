using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class OtherRevVals
    {

        /// <summary>Return an <see cref="OtherRevVals"/> from a tagged object.</summary>
        /// <param name="obj">The tagged object.</param>
        /// <param name="explicitly">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherRevVals"/>.</returns>
        public static OtherRevVals GetInstance(Asn1TaggedObject obj, bool explicitly) =>
            new OtherRevVals(Asn1Sequence.GetInstance(obj, explicitly));

        /// <summary>Return an <see cref="OtherRevVals"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherRevVals"/>.</returns>
        public static OtherRevVals GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OtherRevVals(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the other rev vals data.</summary>
        public Asn1Encodable OtherRevValsData => otherRevVals;

        /// <summary>Gets the other rev vals object.</summary>
        [Obsolete("Use 'OtherRevValsData' instead")]
        public Asn1Object OtherRevValsObject => otherRevVals.ToAsn1Object();
    }
}
