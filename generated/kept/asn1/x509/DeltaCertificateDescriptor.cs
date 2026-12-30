using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class DeltaCertificateDescriptor
    {

        /// <summary>Return an <see cref="DeltaCertificateDescriptor"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DeltaCertificateDescriptor"/>.</returns>
        public static DeltaCertificateDescriptor GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DeltaCertificateDescriptor(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="DeltaCertificateDescriptor"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="DeltaCertificateDescriptor"/>.</returns>
        public static DeltaCertificateDescriptor GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new DeltaCertificateDescriptor(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
