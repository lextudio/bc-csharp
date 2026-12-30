using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class AttributeCertificateInfo
    {

        /// <summary>Return an <see cref="AttributeCertificateInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="AttributeCertificateInfo"/>.</returns>
        public static AttributeCertificateInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new AttributeCertificateInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
