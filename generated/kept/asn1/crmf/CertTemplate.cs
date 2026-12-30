using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Crmf
{
    partial class CertTemplate
    {

        /// <summary>Return an <see cref="CertTemplate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertTemplate"/>.</returns>
        public static CertTemplate GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertTemplate(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertTemplate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertTemplate"/>.</returns>
        public static CertTemplate GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertTemplate(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private Asn1Sequence CreateSequence()
        {
            Asn1EncodableVector v = new Asn1EncodableVector(10);
            v.AddOptionalTagged(false, 0, version);
            v.AddOptionalTagged(false, 1, serialNumber);
            v.AddOptionalTagged(false, 2, signingAlg);
            v.AddOptionalTagged(true, 3, issuer); // CHOICE
            v.AddOptionalTagged(false, 4, validity);
            v.AddOptionalTagged(true, 5, subject); // CHOICE
            v.AddOptionalTagged(false, 6, publicKey);
            v.AddOptionalTagged(false, 7, issuerUID);
            v.AddOptionalTagged(false, 8, subjectUID);
            v.AddOptionalTagged(false, 9, extensions);
            return new DerSequence(v);
        }
    }
}
