using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class EnvelopedData
    {

        /// <summary>Return an <see cref="EnvelopedData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="EnvelopedData"/>.</returns>
        public static EnvelopedData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new EnvelopedData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
