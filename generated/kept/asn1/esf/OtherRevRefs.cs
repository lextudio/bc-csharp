using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class OtherRevRefs
    {

        /// <summary>Return an <see cref="OtherRevRefs"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherRevRefs"/>.</returns>
        public static OtherRevRefs GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OtherRevRefs(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="OtherRevRefs"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherRevRefs"/>.</returns>
        public static OtherRevRefs GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OtherRevRefs(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Gets the other rev refs data.</summary>
        public Asn1Encodable OtherRevRefsData => otherRevRefs;

        /// <summary>Gets the other rev refs object.</summary>
        [Obsolete("Use 'OtherRevRefsData' instead")]
        public Asn1Object OtherRevRefsObject => otherRevRefs.ToAsn1Object();
    }
}
