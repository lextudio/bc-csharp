using System;

namespace Org.BouncyCastle.Asn1.Esf
{
    partial class CrlValidatedID
    {

        /// <summary>Return an <see cref="CrlValidatedID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlValidatedID"/>.</returns>
        public static CrlValidatedID GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlValidatedID(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CrlValidatedID"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CrlValidatedID"/>.</returns>
        public static CrlValidatedID GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CrlValidatedID(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
