using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class CAKeyUpdAnnContent
    {

        /// <summary>Return an <see cref="CAKeyUpdAnnContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CAKeyUpdAnnContent"/>.</returns>
        public static CAKeyUpdAnnContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CAKeyUpdAnnContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="CAKeyUpdAnnContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="CAKeyUpdAnnContent"/>.</returns>
        public static CAKeyUpdAnnContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new CAKeyUpdAnnContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
