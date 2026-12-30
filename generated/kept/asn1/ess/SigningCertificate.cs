using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Ess
{
    partial class SigningCertificate
    {

        /// <summary>Return an <see cref="SigningCertificate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SigningCertificate"/>.</returns>
        public static SigningCertificate GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new SigningCertificate(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="SigningCertificate"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SigningCertificate"/>.</returns>
        public static SigningCertificate GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new SigningCertificate(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
