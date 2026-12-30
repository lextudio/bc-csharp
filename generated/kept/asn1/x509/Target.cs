using System;
using System.Diagnostics;

namespace Org.BouncyCastle.Asn1.X509
{
    partial class Target
    {
        /// <summary>A choice type, holding the alternative that was selected.</summary>
        public enum Choice
        {
            /// <summary>The target is a name (targetName).</summary>
            Name = 0,
            /// <summary>The target is a group (targetGroup).</summary>
            Group = 1
        };

        /// <summary>Return an <see cref="Target"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Target"/>.</returns>
        public static Target GetInstance(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetInstanceChoice(taggedObject, declaredExplicit, GetInstance);

        /// <summary>Return an <see cref="Target"/> from the given element, if it is one.</summary>
        /// <param name="element">The element.</param>
        /// <returns>The <see cref="Target"/>, or null if <paramref name="element"/> is of another type.</returns>
        /// <exception cref="ArgumentNullException"><paramref name="element"/> is null.</exception>
        public static Target GetOptional(Asn1Encodable element)
        {
            if (element == null)
                throw new ArgumentNullException(nameof(element));

            if (element is Target target)
                return target;

            Asn1TaggedObject taggedObject = Asn1TaggedObject.GetOptional(element);
            if (taggedObject != null)
            {
                if (taggedObject.HasContextTag((int)Choice.Name) ||
                    taggedObject.HasContextTag((int)Choice.Group))
                {
                    return new Target(taggedObject);
                }
            }

            return null;
        }

        /// <summary>Return an <see cref="Target"/> from a tagged object.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">true if the tagging is explicit, false if implicit.</param>
        /// <returns>The <see cref="Target"/>.</returns>
        public static Target GetTagged(Asn1TaggedObject taggedObject, bool declaredExplicit) =>
            Asn1Utilities.GetTaggedChoice(taggedObject, declaredExplicit, GetInstance);

        /**
         * Constructor from given details.
         * <p>
         * Exactly one of the parameters must be not <code>null</code>.</p>
         *
         * @param type the choice type to apply to the name.
         * @param name the general name.
         * @throws ArgumentException if type is invalid.
         */
        public Target(Choice type, GeneralName name)
            : this(new DerTaggedObject((int)type, name))
        {
        }
    }
}
