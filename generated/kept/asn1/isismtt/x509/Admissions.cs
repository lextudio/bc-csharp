using System;

using Org.BouncyCastle.Asn1.X509;

namespace Org.BouncyCastle.Asn1.IsisMtt.X509
{
    partial class Admissions
    {

        /// <summary>Return an <see cref="Admissions"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Admissions"/>.</returns>
        public static Admissions GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Admissions(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="Admissions"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Admissions"/>.</returns>
        public static Admissions GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Admissions(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
