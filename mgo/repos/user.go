package repos

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/deicod/auth/core"
	"github.com/deicod/auth/internal/ctxutil"
	"github.com/deicod/auth/mgo/models"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

type UserRepository struct {
	coll    *mongo.Collection
	timeout time.Duration
}

func NewUserRepository(coll *mongo.Collection, timeout time.Duration) *UserRepository {
	return &UserRepository{coll: coll, timeout: timeout}
}

func (r *UserRepository) withContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if r.timeout <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, r.timeout)
}

func (r *UserRepository) Create(ctx context.Context, user models.User) (models.User, error) {
	ctx, cancel := r.withContext(ctx)
	defer cancel()

	if user.ID.IsZero() {
		user.ID = bson.NewObjectID()
	}
	_, err := r.coll.InsertOne(ctx, user)
	return user, userError(err, "mgo.user.insert")
}

func (r *UserRepository) FindByEmail(ctx context.Context, email string) (models.User, error) {
	ctx, cancel := r.withContext(ctx)
	defer cancel()

	var user models.User
	err := r.coll.FindOne(ctx, bson.M{"email": email}).Decode(&user)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return user, err
		}
		return user, ctxutil.NormalizeError(err, "mgo.user.find_by_email")
	}
	return user, nil
}

func (r *UserRepository) FindByUsername(ctx context.Context, username string) (models.User, error) {
	ctx, cancel := r.withContext(ctx)
	defer cancel()

	var user models.User
	// Use the same collation as the final unique index, including ASCII I/i.
	// Fixed BSON fields and a string $eq operand keep input in the value position.
	filter := struct {
		Username struct {
			Equal string `bson:"$eq"`
		} `bson:"username"`
	}{}
	filter.Username.Equal = username
	err := r.coll.FindOne(ctx, filter, options.FindOne().SetCollation(UsernameCollation())).Decode(&user)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return user, err
		}
		return user, ctxutil.NormalizeError(err, "mgo.user.find_by_username")
	}
	return user, nil
}

func (r *UserRepository) FindByID(ctx context.Context, id bson.ObjectID) (models.User, error) {
	ctx, cancel := r.withContext(ctx)
	defer cancel()

	var user models.User
	err := r.coll.FindOne(ctx, bson.M{"_id": id}).Decode(&user)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return user, err
		}
		return user, ctxutil.NormalizeError(err, "mgo.user.find_by_id")
	}
	return user, nil
}

func (r *UserRepository) UpdateFields(ctx context.Context, id bson.ObjectID, fields bson.M) error {
	if len(fields) == 0 {
		return nil
	}
	if err := validateUserUpdateFields(fields); err != nil {
		return err
	}

	ctx, cancel := r.withContext(ctx)
	defer cancel()

	update := bson.M{"$set": fields}
	result, err := r.coll.UpdateByID(ctx, id, update)
	if err != nil {
		return userError(err, "mgo.user.update_fields")
	}
	if result.MatchedCount == 0 {
		return core.ErrUserNotFound
	}
	return nil
}

func validateUserUpdateFields(fields bson.M) error {
	for column := range fields {
		switch column {
		case "email", "username", "password_hash", "role", "is_verified", "created_at", "updated_at", "verified_at", "last_login_at":
		default:
			return fmt.Errorf("invalid column: %s", column)
		}
	}
	return nil
}

// ChangePasswordHash updates credentials only if the verified hash is still current.
func (r *UserRepository) ChangePasswordHash(ctx context.Context, id bson.ObjectID, oldHash, newHash string, updatedAt time.Time) error {
	ctx, cancel := r.withContext(ctx)
	defer cancel()

	result, err := r.coll.UpdateOne(ctx, bson.M{"_id": id, "password_hash": oldHash},
		bson.M{"$set": bson.M{"password_hash": newHash, "updated_at": updatedAt}})
	if err != nil {
		return userError(err, "mgo.user.change_password")
	}
	if result.MatchedCount == 0 {
		return core.ErrInvalidCredentials
	}
	return nil
}

func (r *UserRepository) DeleteByID(ctx context.Context, id bson.ObjectID) error {
	ctx, cancel := r.withContext(ctx)
	defer cancel()

	_, err := r.coll.DeleteOne(ctx, bson.M{"_id": id})
	return ctxutil.NormalizeError(err, "mgo.user.delete_by_id")
}
