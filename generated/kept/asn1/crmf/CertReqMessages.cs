namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class CertReqMessages
    {

        /// <summary>Return an <see cref="CertReqMessages"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertReqMessages"/>.</returns>
        public static CertReqMessages GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertReqMessages(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertReqMessages"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertReqMessages"/>.</returns>
        public static CertReqMessages GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertReqMessages(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
