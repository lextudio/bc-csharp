using System;

namespace Org.BouncyCastle.Asn1.Icao
{
    partial class LdsVersionInfo
    {

        /// <summary>Return an <see cref="LdsVersionInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="LdsVersionInfo"/>.</returns>
        public static LdsVersionInfo GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new LdsVersionInfo(Asn1Sequence.GetInstance(taggedObject, declaredExplicit));

        /// <summary>Return an <see cref="LdsVersionInfo"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>
        /// The <see cref="LdsVersionInfo"/>, or null if <paramref name="element"/> is of another type.
        /// </returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static LdsVersionInfo GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is LdsVersionInfo ldsVersionInfo)
                return ldsVersionInfo;

            Asn1Sequence asn1Sequence = Asn1Sequence.GetOptional(element);
            if (asn1Sequence != null)
                return new LdsVersionInfo(asn1Sequence);

            return null;
        }

        /// <summary>Return an <see cref="LdsVersionInfo"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="LdsVersionInfo"/>.</returns>
        public static LdsVersionInfo GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            new LdsVersionInfo(Asn1Sequence.GetTagged(taggedObject, declaredExplicit));
    }
}
