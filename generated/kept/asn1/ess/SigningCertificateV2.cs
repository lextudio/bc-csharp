using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ess
{
    partial class SigningCertificateV2
    {

        /// <summary>Return an <see cref="SigningCertificateV2"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SigningCertificateV2"/>.</returns>
        public static SigningCertificateV2 GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SigningCertificateV2(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SigningCertificateV2"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SigningCertificateV2"/>.</returns>
        public static SigningCertificateV2 GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SigningCertificateV2(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
