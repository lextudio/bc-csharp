using System;

namespace Org.BouncyCastle.Asn1.Cms
{
    partial class MetaData
    {

        /// <summary>Return an <see cref="MetaData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="MetaData"/>.</returns>
        public static MetaData GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new MetaData(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="MetaData"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="MetaData"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static MetaData GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is MetaData metaData)
                return metaData;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new MetaData(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="MetaData"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="MetaData"/>.</returns>
        public static MetaData GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new MetaData(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
