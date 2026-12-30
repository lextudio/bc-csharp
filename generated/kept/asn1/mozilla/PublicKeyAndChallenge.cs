using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Mozilla
{
    partial class PublicKeyAndChallenge
    {

        /// <summary>Return an <see cref="PublicKeyAndChallenge"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PublicKeyAndChallenge"/>.</returns>
        public static PublicKeyAndChallenge GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new PublicKeyAndChallenge(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="PublicKeyAndChallenge"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PublicKeyAndChallenge"/>.</returns>
        public static PublicKeyAndChallenge GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new PublicKeyAndChallenge(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }

        /// <summary>Gets the spki.</summary>
        public SubjectPublicKeyInfo Spki => spki;
    }
}
