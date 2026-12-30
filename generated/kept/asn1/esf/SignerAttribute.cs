using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class SignerAttribute
    {

        /// <summary>Return an <see cref="SignerAttribute"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignerAttribute"/>.</returns>
        public static SignerAttribute GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignerAttribute(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="SignerAttribute"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SignerAttribute"/>.</returns>
        public static SignerAttribute GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new SignerAttribute(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
