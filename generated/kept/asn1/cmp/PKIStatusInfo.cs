using System;

using Org.BouncyCastle.Math;

namespace Org.BouncyCastle.Asn1.Cmp
{
    partial class PkiStatusInfo
    {

        /// <summary>Return an <see cref="PkiStatusInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="PkiStatusInfo"/>.</returns>
        public static PkiStatusInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit)
        {
            return new PkiStatusInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
        }

        /// <summary>Return an <see cref="PkiStatusInfo"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="PkiStatusInfo"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static PkiStatusInfo GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is PkiStatusInfo pkiStatusInfo)
                return pkiStatusInfo;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new PkiStatusInfo(asn1Sequence);

            return null;
        }
    }
}
