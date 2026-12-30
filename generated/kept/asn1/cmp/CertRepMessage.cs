using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class CertRepMessage
    {

        /// <summary>Return an <see cref="CertRepMessage"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertRepMessage"/>.</returns>
        public static CertRepMessage GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertRepMessage(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CertRepMessage"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CertRepMessage"/>.</returns>
        public static CertRepMessage GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CertRepMessage(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
