using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class OtherName
    {

        /// <summary>Return an <see cref="OtherName"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherName"/>.</returns>
        public static OtherName GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OtherName(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="OtherName"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OtherName"/>.</returns>
        public static OtherName GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OtherName(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
