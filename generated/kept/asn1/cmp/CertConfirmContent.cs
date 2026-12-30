namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class CertConfirmContent
    {

        /// <summary>Return an <see cref="CertConfirmContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertConfirmContent"/>.</returns>
        public static CertConfirmContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertConfirmContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertConfirmContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertConfirmContent"/>.</returns>
        public static CertConfirmContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertConfirmContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
