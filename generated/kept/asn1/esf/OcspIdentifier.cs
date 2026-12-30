using System;

using Org.BouncyCastle.Asn1.Ocsp;
using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class OcspIdentifier
    {

        /// <summary>Return an <see cref="OcspIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspIdentifier"/>.</returns>
        public static OcspIdentifier GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspIdentifier(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="OcspIdentifier"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="OcspIdentifier"/>.</returns>
        public static OcspIdentifier GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new OcspIdentifier(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));

        /// <summary>Create a new <see cref="OcspIdentifier"/>.</summary>
        /// <param name="ocspResponderID">The ocsp responder ID.</param>
        /// <param name="producedAt">The produced at.</param>
        public OcspIdentifier(ResponderID ocspResponderID, DateTime producedAt)
            : this(ocspResponderID, Rfc5280Asn1Utilities.CreateGeneralizedTime(producedAt))
        {
        }

        /// <summary>Gets the produced at data.</summary>
        public Asn1GeneralizedTime ProducedAtData => producedAt;
    }
}
