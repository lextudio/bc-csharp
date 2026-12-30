using System;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class RootCaKeyUpdateContent
    {

        /// <summary>Return an <see cref="RootCaKeyUpdateContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RootCaKeyUpdateContent"/>.</returns>
        public static RootCaKeyUpdateContent GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RootCaKeyUpdateContent(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="RootCaKeyUpdateContent"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="RootCaKeyUpdateContent"/>.</returns>
        public static RootCaKeyUpdateContent GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new RootCaKeyUpdateContent(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
