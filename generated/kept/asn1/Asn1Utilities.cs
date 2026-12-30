using System;
using System.IO;

using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Asn1
{
    partial class Asn1Utilities
    {

        /// <summary>Get an instance of a CHOICE type from an object.</summary>
        /// <param name="obj">An instance of the type, an object from which one can be constructed, or null.</param>
        /// <param name="optionalConstructor">
        /// A function that constructs the choice from an ASN.1 element, returning null if the element is not valid.
        /// </param>
        /// <returns>The instance, or null if <paramref name="obj"/> is null.</returns>
        /// <exception cref="ArgumentException">The object is not valid.</exception>
        public static TChoice GetInstanceChoice<TChoice>(object obj, Func<Asn1Encodable, TChoice> optionalConstructor)
            where TChoice : Asn1Encodable, IAsn1Choice
        {
            if (obj == null)
                return null;

            if (obj is byte[] bytes)
            {
                try
                {
                    obj = Asn1Object.FromByteArray(bytes);
                }
                catch (IOException e)
                {
                    var choiceName = Platform.GetTypeName(typeof(TChoice));
                    throw new ArgumentException($"failed to construct {choiceName} from byte[]", nameof(obj), e);
                }
            }

            if (obj is Asn1Encodable element)
            {
                var result = optionalConstructor(element);
                if (result != null)
                    return result;
            }

            throw new ArgumentException("Invalid object: " + Platform.GetTypeName(obj), nameof(obj));
        }

        /// <summary>
        /// Get an instance of an untagged CHOICE type from a context-specific tagged object that wraps it explicitly.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// true if the tagging was declared as explicit, which is required for a CHOICE type.
        /// </param>
        /// <param name="constructor">A function that constructs the choice from an ASN.1 element.</param>
        /// <returns>The instance.</returns>
        /// <exception cref="ArgumentException">The tagging was not declared as explicit.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        public static TChoice GetInstanceChoice<TChoice>(Asn1TaggedObject taggedObject, bool declaredExplicit,
            Func<Asn1Encodable, TChoice> constructor)
            where TChoice : Asn1Encodable, IAsn1Choice
        {
            if (!declaredExplicit)
            {
                var message = string.Format(
                    "Implicit tagging cannot be used with untagged choice type {0} (X.680 30.6, 30.8).",
                    Platform.GetTypeName(typeof(TChoice)));

                throw new ArgumentException(message, nameof(declaredExplicit));
            }
            if (taggedObject == null)
                throw new ArgumentNullException(nameof(taggedObject));

            return constructor(GetExplicitContextBaseObject(taggedObject));
        }

        /// <summary>Get an instance of an untagged CHOICE type from a tagged object that wraps it explicitly.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="declaredExplicit">
        /// true if the tagging was declared as explicit, which is required for a CHOICE type.
        /// </param>
        /// <param name="constructor">A function that constructs the choice from an ASN.1 element.</param>
        /// <returns>The instance.</returns>
        /// <exception cref="ArgumentException">The tagging was not declared as explicit.</exception>
        /// <exception cref="ArgumentNullException"><paramref name="taggedObject"/> is null.</exception>
        public static TChoice GetTaggedChoice<TChoice>(Asn1TaggedObject taggedObject, bool declaredExplicit,
            Func<Asn1Encodable, TChoice> constructor)
            where TChoice : Asn1Encodable, IAsn1Choice
        {
            if (!declaredExplicit)
            {
                var message = string.Format(
                    "Implicit tagging cannot be used with untagged choice type {0} (X.680 30.6, 30.8).",
                    Platform.GetTypeName(typeof(TChoice)));

                throw new ArgumentException(message, nameof(declaredExplicit));
            }
            if (taggedObject == null)
                throw new ArgumentNullException(nameof(taggedObject));

            return constructor(taggedObject.GetExplicitBaseObject());
        }

        /// <summary>Try to get the base object of an explicitly tagged object with the expected tag.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="baseObject">On success, the base object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not tagged as declared.
        /// </exception>
        public static bool TryGetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass,
            out Asn1Encodable baseObject)
        {
            bool result = taggedObject.HasTagClass(tagClass);
            baseObject = result ? taggedObject.GetExplicitBaseObject() : null;
            return result;
        }

        /// <summary>Try to get the base object of an explicitly tagged object with the expected tag.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="baseObject">On success, the base object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not tagged as declared.
        /// </exception>
        public static bool TryGetExplicitBaseObject(Asn1TaggedObject taggedObject, int tagClass, int tagNo,
            out Asn1Encodable baseObject)
        {
            bool result = taggedObject.HasTag(tagClass, tagNo);
            baseObject = result ? taggedObject.GetExplicitBaseObject() : null;
            return result;
        }

        /// <summary>Try to get the base object of an explicitly tagged object with the expected tag.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="baseObject">On success, the base object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not tagged as declared.
        /// </exception>
        public static bool TryGetExplicitContextBaseObject(Asn1TaggedObject taggedObject, out Asn1Encodable baseObject)
        {
            return TryGetExplicitBaseObject(taggedObject, Asn1Tags.ContextSpecific, out baseObject);
        }

        /// <summary>Try to get the base object of an explicitly tagged object with the expected tag.</summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="baseObject">On success, the base object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not tagged as declared.
        /// </exception>
        public static bool TryGetExplicitContextBaseObject(Asn1TaggedObject taggedObject, int tagNo,
            out Asn1Encodable baseObject)
        {
            return TryGetExplicitBaseObject(taggedObject, Asn1Tags.ContextSpecific, tagNo, out baseObject);
        }


        /*
         * Wrappers for Asn1TaggedObject.GetOptional
         */

        /// <summary>Get a value from an element, if the element is a tagged object with the expected tag.</summary>
        /// <param name="element">The element.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>The result, or null if the element is not a matching tagged object.</returns>
        public static TResult GetOptionalContextTagged<TState, TResult>(Asn1Encodable element, int tagNo, TState state,
            Func<Asn1TaggedObject, TState, TResult> constructor)
            where TResult : class
        {
            return GetOptionalTagged(element, Asn1Tags.ContextSpecific, tagNo, state, constructor);
        }

        /// <summary>Get a value from an element, if the element is a tagged object with the expected tag.</summary>
        /// <param name="element">The element.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>The result, or null if the element is not a matching tagged object.</returns>
        public static TResult GetOptionalTagged<TState, TResult>(Asn1Encodable element, int tagClass, int tagNo,
            TState state, Func<Asn1TaggedObject, TState, TResult> constructor)
            where TResult : class
        {
            var taggedObject = Asn1TaggedObject.GetOptional(element, tagClass, tagNo);

            return taggedObject == null ? null : constructor(taggedObject, state);
        }

        /// <summary>
        /// Try to get a value from an element, if the element is a tagged object with the expected tag.
        /// </summary>
        /// <param name="element">The element.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="result">On success, the result.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>true if the element is a matching tagged object, false otherwise.</returns>
        public static bool TryGetOptionalContextTagged<TState, TResult>(Asn1Encodable element, int tagNo, TState state,
            out TResult result, Func<Asn1TaggedObject, TState, TResult> constructor)
        {
            return TryGetOptionalTagged(element, Asn1Tags.ContextSpecific, tagNo, state, out result, constructor);
        }

        /// <summary>
        /// Try to get a value from an element, if the element is a tagged object with the expected tag.
        /// </summary>
        /// <param name="element">The element.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="result">On success, the result.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>true if the element is a matching tagged object, false otherwise.</returns>
        public static bool TryGetOptionalTagged<TState, TResult>(Asn1Encodable element, int tagClass, int tagNo,
            TState state, out TResult result, Func<Asn1TaggedObject, TState, TResult> constructor)
        {
            var taggedObject = Asn1TaggedObject.GetOptional(element, tagClass, tagNo);
            if (taggedObject != null)
            {
                result = constructor(taggedObject, state);
                return true;
            }

            result = default;
            return false;
        }

        /// <summary>
        /// Try to get the base object of an explicitly tagged object, as a tagged object, if it has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="baseTagged">On success, the base tagged object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not explicitly tagged, or its base object is not a tagged object.
        /// </exception>
        public static bool TryGetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass,
            out Asn1TaggedObject baseTagged)
        {
            bool result = taggedObject.HasTagClass(tagClass);
            baseTagged = result ? taggedObject.GetExplicitBaseTagged() : null;
            return result;
        }

        /// <summary>
        /// Try to get the base object of an explicitly tagged object, as a tagged object, if it has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="baseTagged">On success, the base tagged object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not explicitly tagged, or its base object is not a tagged object.
        /// </exception>
        public static bool TryGetExplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo,
            out Asn1TaggedObject baseTagged)
        {
            bool result = taggedObject.HasTag(tagClass, tagNo);
            baseTagged = result ? taggedObject.GetExplicitBaseTagged() : null;
            return result;
        }

        /// <summary>
        /// Try to get the base object of an explicitly tagged object, as a tagged object, if it has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="baseTagged">On success, the base tagged object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not explicitly tagged, or its base object is not a tagged object.
        /// </exception>
        public static bool TryGetExplicitContextBaseTagged(Asn1TaggedObject taggedObject,
            out Asn1TaggedObject baseTagged)
        {
            return TryGetExplicitBaseTagged(taggedObject, Asn1Tags.ContextSpecific, out baseTagged);
        }

        /// <summary>
        /// Try to get the base object of an explicitly tagged object, as a tagged object, if it has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="baseTagged">On success, the base tagged object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not explicitly tagged, or its base object is not a tagged object.
        /// </exception>
        public static bool TryGetExplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo,
            out Asn1TaggedObject baseTagged)
        {
            return TryGetExplicitBaseTagged(taggedObject, Asn1Tags.ContextSpecific, tagNo, out baseTagged);
        }

        /// <summary>
        /// Try to get the base object of an implicitly tagged object, as a tagged object with the given base tag, if it
        /// has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="baseTagClass">The tag class of the base object.</param>
        /// <param name="baseTagNo">The tag number of the base object.</param>
        /// <param name="baseTagged">On success, the base tagged object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="ArgumentException">
        /// The tag matched but <paramref name="baseTagClass"/> is not a valid tag class.
        /// </exception>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not implicitly tagged, or its base does not have the expected tag.
        /// </exception>
        public static bool TryGetImplicitBaseTagged(Asn1TaggedObject taggedObject, int tagClass, int tagNo,
            int baseTagClass, int baseTagNo, out Asn1TaggedObject baseTagged)
        {
            bool result = taggedObject.HasTag(tagClass, tagNo);
            baseTagged = result ? taggedObject.GetImplicitBaseTagged(baseTagClass, baseTagNo) : null;
            return result;
        }

        /// <summary>
        /// Try to get the base object of an implicitly tagged object, as a tagged object with the given base tag, if it
        /// has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="baseTagClass">The tag class of the base object.</param>
        /// <param name="baseTagNo">The tag number of the base object.</param>
        /// <param name="baseTagged">On success, the base tagged object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="ArgumentException">
        /// The tag matched but <paramref name="baseTagClass"/> is not a valid tag class.
        /// </exception>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not implicitly tagged, or its base does not have the expected tag.
        /// </exception>
        public static bool TryGetImplicitContextBaseTagged(Asn1TaggedObject taggedObject, int tagNo, int baseTagClass,
            int baseTagNo, out Asn1TaggedObject baseTagged)
        {
            return TryGetImplicitBaseTagged(taggedObject, Asn1Tags.ContextSpecific, tagNo, baseTagClass, baseTagNo,
                out baseTagged);
        }

        /// <summary>
        /// Try to get the base object of a tagged object as a universal object, if it has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="declaredExplicit">true if the tagging was declared as explicit, false if implicit.</param>
        /// <param name="baseTagNo">The universal tag number of the base object.</param>
        /// <param name="baseUniversal">On success, the base object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="ArgumentException">
        /// The tag matched but <paramref name="baseTagNo"/> is not a supported universal tag number.
        /// </exception>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not tagged as declared.
        /// </exception>
        public static bool TryGetBaseUniversal(Asn1TaggedObject taggedObject, int tagClass, int tagNo,
            bool declaredExplicit, int baseTagNo, out Asn1Object baseUniversal)
        {
            bool result = taggedObject.HasTag(tagClass, tagNo);
            baseUniversal = result ? taggedObject.GetBaseUniversal(declaredExplicit, baseTagNo) : null;
            return result;
        }

        /// <summary>
        /// Try to get the base object of a tagged object as a universal object, if it has the expected tag.
        /// </summary>
        /// <param name="taggedObject">The tagged object.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="declaredExplicit">true if the tagging was declared as explicit, false if implicit.</param>
        /// <param name="baseTagNo">The universal tag number of the base object.</param>
        /// <param name="baseUniversal">On success, the base object.</param>
        /// <returns>true if the tag matched, false otherwise.</returns>
        /// <exception cref="ArgumentException">
        /// The tag matched but <paramref name="baseTagNo"/> is not a supported universal tag number.
        /// </exception>
        /// <exception cref="InvalidOperationException">
        /// The tag matched but the object is not tagged as declared.
        /// </exception>
        public static bool TryGetContextBaseUniversal(Asn1TaggedObject taggedObject, int tagNo, bool declaredExplicit,
            int baseTagNo, out Asn1Object baseUniversal)
        {
            return TryGetBaseUniversal(taggedObject, Asn1Tags.ContextSpecific, tagNo, declaredExplicit, baseTagNo,
                out baseUniversal);
        }

        /// <exception cref="IOException"/>
        public static bool TryParseExplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass,
            out Asn1TaggedObjectParser baseTagged)
        {
            bool result = taggedObjectParser.TagClass == tagClass;
            baseTagged = result ? taggedObjectParser.ParseExplicitBaseTagged() : null;
            return result;
        }

        /// <exception cref="IOException"/>
        public static bool TryParseExplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass,
            int tagNo, out Asn1TaggedObjectParser baseTagged)
        {
            bool result = taggedObjectParser.HasTag(tagClass, tagNo);
            baseTagged = result ? taggedObjectParser.ParseExplicitBaseTagged() : null;
            return result;
        }

        /// <exception cref="IOException"/>
        public static bool TryParseExplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser,
            out Asn1TaggedObjectParser baseTagged)
        {
            return TryParseExplicitBaseTagged(taggedObjectParser, Asn1Tags.ContextSpecific, out baseTagged);
        }

        /// <exception cref="IOException"/>
        public static bool TryParseExplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagNo,
            out Asn1TaggedObjectParser baseTagged)
        {
            return TryParseExplicitBaseTagged(taggedObjectParser, Asn1Tags.ContextSpecific, tagNo, out baseTagged);
        }

        /// <exception cref="IOException"/>
        public static bool TryParseImplicitBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagClass,
            int tagNo, int baseTagClass, int baseTagNo, out Asn1TaggedObjectParser baseTagged)
        {
            bool result = taggedObjectParser.HasTag(tagClass, tagNo);
            baseTagged = result ? taggedObjectParser.ParseImplicitBaseTagged(baseTagClass, baseTagNo) : null;
            return result;
        }

        /// <exception cref="IOException"/>
        public static bool TryParseImplicitContextBaseTagged(Asn1TaggedObjectParser taggedObjectParser, int tagNo,
            int baseTagClass, int baseTagNo, out Asn1TaggedObjectParser baseTagged)
        {
            return TryParseImplicitBaseTagged(taggedObjectParser, Asn1Tags.ContextSpecific, tagNo, baseTagClass,
                baseTagNo, out baseTagged);
        }

        /// <exception cref="IOException"/>
        public static bool TryParseBaseUniversal(Asn1TaggedObjectParser taggedObjectParser, int tagClass, int tagNo,
            bool declaredExplicit, int baseTagNo, out IAsn1Convertible baseUniversal)
        {
            bool result = taggedObjectParser.HasTag(tagClass, tagNo);
            baseUniversal = result ? taggedObjectParser.ParseBaseUniversal(declaredExplicit, baseTagNo) : null;
            return result;
        }

        /// <exception cref="IOException"/>
        public static bool TryParseContextBaseUniversal(Asn1TaggedObjectParser taggedObjectParser, int tagNo,
            bool declaredExplicit, int baseTagNo, out IAsn1Convertible baseUniversal)
        {
            return TryParseBaseUniversal(taggedObjectParser, Asn1Tags.ContextSpecific, tagNo, declaredExplicit,
                baseTagNo, out baseUniversal);
        }

        /// <exception cref="IOException"/>
        public static bool TryParseExplicitBaseObject(Asn1TaggedObjectParser taggedObjectParser, int tagClass,
            int tagNo, out IAsn1Convertible baseObject)
        {
            bool result = taggedObjectParser.HasTag(tagClass, tagNo);
            baseObject = result ? taggedObjectParser.ParseExplicitBaseObject() : null;
            return result;
        }

        /// <exception cref="IOException"/>
        public static bool TryParseExplicitContextBaseObject(Asn1TaggedObjectParser taggedObjectParser, int tagNo,
            out IAsn1Convertible baseObject)
        {
            return TryParseExplicitBaseObject(taggedObjectParser, Asn1Tags.ContextSpecific, tagNo, out baseObject);
        }


        
        /// <summary>Read the next element of a sequence, advancing the position.</summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="constructor">A function that constructs the result from the element.</param>
        /// <returns>The result.</returns>
        /// <exception cref="ArgumentException">There are no more elements in the sequence.</exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="sequencePosition"/> is negative.</exception>
        public static TResult Read<TResult>(Asn1Sequence sequence, ref int sequencePosition,
            Func<Asn1Encodable, TResult> constructor)
            where TResult : class
        {
            var element = RequireElement(sequence, ref sequencePosition);
            return constructor(element);
        }

        /// <summary>
        /// Read the next element of a sequence as a tagged object with the expected tag, advancing the position.
        /// </summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>The result.</returns>
        /// <exception cref="ArgumentException">
        /// There are no more elements in the sequence, or the next element is not a tagged object.
        /// </exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="sequencePosition"/> is negative.</exception>
        /// <exception cref="InvalidOperationException">The next element does not have the expected tag.</exception>
        public static TResult ReadContextTagged<TState, TResult>(Asn1Sequence sequence, ref int sequencePosition,
            int tagNo, TState state, Func<Asn1TaggedObject, TState, TResult> constructor)
        {
            return ReadTagged(sequence, ref sequencePosition, Asn1Tags.ContextSpecific, tagNo, state, constructor);
        }

        /// <summary>
        /// Read the next element of a sequence as a tagged object with the expected tag, advancing the position.
        /// </summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>The result.</returns>
        /// <exception cref="ArgumentException">
        /// There are no more elements in the sequence, or the next element is not a tagged object.
        /// </exception>
        /// <exception cref="ArgumentOutOfRangeException"><paramref name="sequencePosition"/> is negative.</exception>
        /// <exception cref="InvalidOperationException">The next element does not have the expected tag.</exception>
        public static TResult ReadTagged<TState, TResult>(Asn1Sequence sequence, ref int sequencePosition, int tagClass,
            int tagNo, TState state, Func<Asn1TaggedObject, TState, TResult> constructor)
        {
            var element = RequireElement(sequence, ref sequencePosition);
            var taggedObject = Asn1TaggedObject.GetInstance(element, tagClass, tagNo);
            return constructor(taggedObject, state);
        }

        /// <summary>
        /// Read the next element of a sequence if the constructor accepts it, advancing the position only in that case.
        /// </summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="constructor">
        /// A function that constructs the result from the element, returning null if the element does not match.
        /// </param>
        /// <returns>The result, or null if there is no next element or it was not accepted.</returns>
        public static TResult ReadOptional<TResult>(Asn1Sequence sequence, ref int sequencePosition,
            Func<Asn1Encodable, TResult> constructor)
            where TResult : class
        {
            if (sequencePosition < sequence.Count)
            {
                var result = constructor(sequence[sequencePosition]);
                if (result != null)
                {
                    sequencePosition++;
                    return result;
                }
            }

            return null;
        }

        /// <summary>
        /// Read the next element of a sequence if it is a tagged object with the expected tag, advancing the position
        /// only in that case.
        /// </summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>The result, or null if there is no next element or it does not have the expected tag.</returns>
        public static TResult ReadOptionalContextTagged<TState, TResult>(Asn1Sequence sequence,
            ref int sequencePosition, int tagNo, TState state, Func<Asn1TaggedObject, TState, TResult> constructor)
            where TResult : class
        {
            return ReadOptionalTagged(sequence, ref sequencePosition, Asn1Tags.ContextSpecific, tagNo, state,
                constructor);
        }

        /// <summary>
        /// Read the next element of a sequence if it is a tagged object with the expected tag, advancing the position
        /// only in that case.
        /// </summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>The result, or null if there is no next element or it does not have the expected tag.</returns>
        public static TResult ReadOptionalTagged<TState, TResult>(Asn1Sequence sequence, ref int sequencePosition,
            int tagClass, int tagNo, TState state, Func<Asn1TaggedObject, TState, TResult> constructor)
            where TResult : class
        {
            if (sequencePosition < sequence.Count &&
                TryGetOptionalTagged(sequence[sequencePosition], tagClass, tagNo, state, out var result, constructor))
            {
                sequencePosition++;
                return result;
            }

            return null;
        }

        /// <summary>
        /// Try to read the next element of a sequence if it is a tagged object with the expected tag, advancing the
        /// position only in that case.
        /// </summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="result">On success, the result.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>true if an element was read, false otherwise.</returns>
        public static bool TryReadOptionalContextTagged<TState, TResult>(Asn1Sequence sequence,
            ref int sequencePosition, int tagNo, TState state, out TResult result,
            Func<Asn1TaggedObject, TState, TResult> constructor)
        {
            return TryReadOptionalTagged(sequence, ref sequencePosition, Asn1Tags.ContextSpecific, tagNo,
                state, out result, constructor);
        }

        /// <summary>
        /// Try to read the next element of a sequence if it is a tagged object with the expected tag, advancing the
        /// position only in that case.
        /// </summary>
        /// <param name="sequence">The sequence.</param>
        /// <param name="sequencePosition">The position in the sequence; advanced if an element is consumed.</param>
        /// <param name="tagClass">The tag class.</param>
        /// <param name="tagNo">The tag number.</param>
        /// <param name="state">The state passed to the constructor.</param>
        /// <param name="result">On success, the result.</param>
        /// <param name="constructor">A function that constructs the result from the tagged object.</param>
        /// <returns>true if an element was read, false otherwise.</returns>
        public static bool TryReadOptionalTagged<TState, TResult>(Asn1Sequence sequence, ref int sequencePosition,
            int tagClass, int tagNo, TState state, out TResult result,
            Func<Asn1TaggedObject, TState, TResult> constructor)
        {
            if (sequencePosition < sequence.Count &&
                TryGetOptionalTagged(sequence[sequencePosition], tagClass, tagNo, state, out result, constructor))
            {
                sequencePosition++;
                return true;
            }

            result = default;
            return false;
        }

        private static Asn1Encodable RequireElement(Asn1Sequence sequence, ref int sequencePosition)
        {
            if (sequencePosition < 0)
                throw new ArgumentOutOfRangeException(nameof(sequencePosition));
            if (sequencePosition >= sequence.Count)
                throw new ArgumentException("Premature end of sequence", nameof(sequence));

            return sequence[sequencePosition++];
        }

            }
}
