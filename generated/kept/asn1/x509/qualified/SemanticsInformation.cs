using System;

namespace Org.BouncyCastle.Asn1.X509.Qualified
{
    partial class SemanticsInformation
    {

        /// <summary>Return an <see cref="SemanticsInformation"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SemanticsInformation"/>.</returns>
        public static SemanticsInformation GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new SemanticsInformation(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="SemanticsInformation"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="SemanticsInformation"/>.</returns>
        public static SemanticsInformation GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new SemanticsInformation(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }
    }
}
