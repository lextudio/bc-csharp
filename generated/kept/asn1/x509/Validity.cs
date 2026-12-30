using System;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class Validity
    {

        /// <summary>Return an <see cref="Validity"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Validity"/>.</returns>
        public static Validity GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new Validity(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
