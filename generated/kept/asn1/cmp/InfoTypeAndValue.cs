using System;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class InfoTypeAndValue
    {

        /// <summary>Return an <see cref="InfoTypeAndValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="InfoTypeAndValue"/>.</returns>
        public static InfoTypeAndValue GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new InfoTypeAndValue(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="InfoTypeAndValue"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="InfoTypeAndValue"/>.</returns>
        public static InfoTypeAndValue GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new InfoTypeAndValue(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
