using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class CertificatePair
    {

        /// <summary>Return an <see cref="CertificatePair"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertificatePair"/>.</returns>
        public static CertificatePair GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertificatePair(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertificatePair"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertificatePair"/>.</returns>
        public static CertificatePair GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertificatePair(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        private void Validate()
        {
            if (forward == null && reverse == null)
                throw new ArgumentException("At least one of the pair shall be present");
        }
    }
}
