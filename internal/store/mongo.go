package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// DefaultDatabase is the database name when the URL names none.
const DefaultDatabase = "vault"

// Mongo is the Store of the module, in the database the deployer runs for it.
type Mongo struct {
	client *mongo.Client
	db     *mongo.Database
}

var _ Store = (*Mongo)(nil)

// mdoc is a person's document as Mongo keeps it.
type mdoc struct {
	ID        string   `bson:"_id"` // acc + "/" + person
	Acc       string   `bson:"acc"`
	Person    string   `bson:"person"`
	Ver       int64    `bson:"ver"`
	State     []byte   `bson:"state"`
	Receivers []string `bson:"rcvs"`
	Due       int64    `bson:"due"`
	OutIDs    []string `bson:"out"`
}

// mpairing is a pending pairing as Mongo keeps it.
type mpairing struct {
	Code     string `bson:"_id"`
	Ver      int64  `bson:"ver"`
	Sealed   []byte `bson:"sealed"`
	Expires  int64  `bson:"exp"`
	Created  int64  `bson:"created"`
	Acc      string `bson:"acc,omitempty"`
	Person   string `bson:"person,omitempty"`
	Rcv      string `bson:"rcv,omitempty"`
	Deadline int64  `bson:"deadline,omitempty"`
	Status   string `bson:"status,omitempty"`
}

type mkey struct {
	ID      string `bson:"_id"` // the account
	Wrapped []byte `bson:"wrapped"`
}

// OpenMongo connects to url, uses database name and makes sure the indexes exist. The error never holds the URL,
// which holds the credentials.
func OpenMongo(ctx context.Context, url, name string) (*Mongo, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(url).SetServerSelectionTimeout(10 * time.Second).
		SetTimeout(30 * time.Second))
	if err != nil {
		return nil, errors.New("store: the database URL is not usable")
	}
	m := &Mongo{client: client, db: client.Database(name)}
	if err := m.Ping(ctx); err != nil {
		_ = client.Disconnect(context.Background())
		return nil, err
	}
	if err := m.indexes(ctx); err != nil {
		_ = client.Disconnect(context.Background())
		return nil, err
	}
	return m, nil
}

func (m *Mongo) people() *mongo.Collection   { return m.db.Collection("people") }
func (m *Mongo) keys() *mongo.Collection     { return m.db.Collection("keys") }
func (m *Mongo) pairings() *mongo.Collection { return m.db.Collection("pairings") }

func (m *Mongo) indexes(ctx context.Context) error {
	_, err := m.people().Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "acc", Value: 1}}},
		{Keys: bson.D{{Key: "rcvs", Value: 1}}},
		{Keys: bson.D{{Key: "due", Value: 1}}},
		{Keys: bson.D{{Key: "out", Value: 1}}},
	})
	if err != nil {
		return fmt.Errorf("store: indexes: %w", err)
	}
	_, err = m.pairings().Indexes().CreateMany(ctx, []mongo.IndexModel{
		{Keys: bson.D{{Key: "exp", Value: 1}}},
		{Keys: bson.D{{Key: "acc", Value: 1}, {Key: "person", Value: 1}}, Options: options.Index().SetSparse(true)},
	})
	if err != nil {
		return fmt.Errorf("store: indexes: %w", err)
	}
	return nil
}

// Close disconnects.
func (m *Mongo) Close(ctx context.Context) error { return m.client.Disconnect(ctx) }

// Drop removes the whole database (tests).
func (m *Mongo) Drop(ctx context.Context) error { return m.db.Drop(ctx) }

// Ping implements Store.
func (m *Mongo) Ping(ctx context.Context) error {
	if err := m.client.Ping(ctx, nil); err != nil {
		return errors.New("store: the database does not answer")
	}
	return nil
}

// usageField is the account field of each collection the module keeps, as a $group key; a collection not here is
// shared as a whole.
var usageField = map[string]string{"people": "$acc", "keys": "$_id", "pairings": "$acc"}

// Usage implements Store: one aggregation per collection, the documents' $bsonSize summed by the account field. A
// document without one (an unbound pairing) is shared.
func (m *Mongo) Usage(ctx context.Context) (Usage, error) {
	names, err := m.db.ListCollectionNames(ctx, bson.M{"type": "collection"})
	if err != nil {
		return Usage{}, fmt.Errorf("store: usage: %w", err)
	}
	u := Usage{Accounts: map[string]int64{}}
	for _, name := range names {
		if strings.HasPrefix(name, "system.") {
			continue
		}
		var by any // nil: the whole collection is shared
		if f, ok := usageField[name]; ok {
			by = f
		}
		cur, err := m.db.Collection(name).Aggregate(ctx, mongo.Pipeline{{{Key: "$group", Value: bson.M{
			"_id": by, "bytes": bson.M{"$sum": bson.M{"$bsonSize": "$$ROOT"}}}}}})
		if err != nil {
			return Usage{}, fmt.Errorf("store: usage of %s: %w", name, err)
		}
		var rows []struct {
			Acc   any   `bson:"_id"`
			Bytes int64 `bson:"bytes"`
		}
		if err := cur.All(ctx, &rows); err != nil {
			return Usage{}, fmt.Errorf("store: usage of %s: %w", name, err)
		}
		for _, r := range rows {
			if acc, ok := r.Acc.(string); ok && acc != "" {
				u.Accounts[acc] += r.Bytes
			} else {
				u.Shared += r.Bytes
			}
		}
	}
	return u, nil
}

// Key implements Store.
func (m *Mongo) Key(ctx context.Context, acc string) ([]byte, error) {
	var k mkey
	err := m.keys().FindOne(ctx, bson.M{"_id": acc}).Decode(&k)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: key: %w", err)
	}
	return k.Wrapped, nil
}

// AddKey implements Store.
func (m *Mongo) AddKey(ctx context.Context, acc string, wrapped []byte) ([]byte, error) {
	_, err := m.keys().InsertOne(ctx, mkey{ID: acc, Wrapped: wrapped})
	if err != nil && !mongo.IsDuplicateKeyError(err) {
		return nil, fmt.Errorf("store: add key: %w", err)
	}
	return m.Key(ctx, acc)
}

func fromM(d mdoc) Doc {
	return Doc{Acc: d.Acc, Person: d.Person, Ver: d.Ver, State: d.State, Receivers: d.Receivers, Due: d.Due,
		OutIDs: d.OutIDs}
}

func (m *Mongo) one(ctx context.Context, filter bson.M) (Doc, error) {
	var d mdoc
	err := m.people().FindOne(ctx, filter).Decode(&d)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return Doc{}, ErrNotFound
	}
	if err != nil {
		return Doc{}, fmt.Errorf("store: find: %w", err)
	}
	return fromM(d), nil
}

func (m *Mongo) many(ctx context.Context, filter bson.M, limit int) ([]Doc, error) {
	opts := options.Find().SetSort(bson.D{{Key: "_id", Value: 1}})
	if limit > 0 {
		opts.SetLimit(int64(limit))
	}
	cur, err := m.people().Find(ctx, filter, opts)
	if err != nil {
		return nil, fmt.Errorf("store: find: %w", err)
	}
	var ds []mdoc
	if err := cur.All(ctx, &ds); err != nil {
		return nil, fmt.Errorf("store: find: %w", err)
	}
	out := make([]Doc, len(ds))
	for i, d := range ds {
		out[i] = fromM(d)
	}
	return out, nil
}

// Get implements Store.
func (m *Mongo) Get(ctx context.Context, acc, person string) (Doc, error) {
	return m.one(ctx, bson.M{"_id": key(acc, person)})
}

// ByReceiver implements Store.
func (m *Mongo) ByReceiver(ctx context.Context, rcv string) (Doc, error) {
	return m.one(ctx, bson.M{"rcvs": rcv})
}

// ByOutIDs implements Store.
func (m *Mongo) ByOutIDs(ctx context.Context, ids []string) ([]Doc, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	return m.many(ctx, bson.M{"out": bson.M{"$in": ids}}, 0)
}

// WithOutbox implements Store.
func (m *Mongo) WithOutbox(ctx context.Context, limit int) ([]Doc, error) {
	return m.many(ctx, bson.M{"out.0": bson.M{"$exists": true}}, limit)
}

// DueBy implements Store.
func (m *Mongo) DueBy(ctx context.Context, now int64, limit int) ([]Doc, error) {
	return m.many(ctx, bson.M{"due": bson.M{"$gt": 0, "$lte": now}}, limit)
}

// Put implements Store.
func (m *Mongo) Put(ctx context.Context, d Doc) (int64, error) {
	next := mdoc{ID: key(d.Acc, d.Person), Acc: d.Acc, Person: d.Person, Ver: d.Ver + 1, State: d.State,
		Receivers: nonNil(d.Receivers), Due: d.Due, OutIDs: nonNil(d.OutIDs)}
	if d.Ver == 0 {
		_, err := m.people().InsertOne(ctx, next)
		if mongo.IsDuplicateKeyError(err) {
			return 0, ErrConflict
		}
		if err != nil {
			return 0, fmt.Errorf("store: put: %w", err)
		}
		return next.Ver, nil
	}
	res, err := m.people().ReplaceOne(ctx, bson.M{"_id": next.ID, "ver": d.Ver}, next)
	if err != nil {
		return 0, fmt.Errorf("store: put: %w", err)
	}
	if res.MatchedCount == 0 {
		return 0, ErrConflict
	}
	return next.Ver, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// DeletePerson implements Store.
func (m *Mongo) DeletePerson(ctx context.Context, acc, person string) error {
	if _, err := m.people().DeleteOne(ctx, bson.M{"_id": key(acc, person)}); err != nil {
		return fmt.Errorf("store: delete person: %w", err)
	}
	if _, err := m.pairings().DeleteMany(ctx, bson.M{"acc": acc, "person": person}); err != nil {
		return fmt.Errorf("store: delete person: %w", err)
	}
	return nil
}

// DeleteAccount implements Store: the key first, so that what is left is unreadable even if the rest fails.
func (m *Mongo) DeleteAccount(ctx context.Context, acc string) error {
	if _, err := m.keys().DeleteOne(ctx, bson.M{"_id": acc}); err != nil {
		return fmt.Errorf("store: delete account key: %w", err)
	}
	if _, err := m.people().DeleteMany(ctx, bson.M{"acc": acc}); err != nil {
		return fmt.Errorf("store: delete account: %w", err)
	}
	if _, err := m.pairings().DeleteMany(ctx, bson.M{"acc": acc}); err != nil {
		return fmt.Errorf("store: delete account: %w", err)
	}
	return nil
}

// GetPairing implements Store.
func (m *Mongo) GetPairing(ctx context.Context, code string) (Pairing, error) {
	var p mpairing
	err := m.pairings().FindOne(ctx, bson.M{"_id": code}).Decode(&p)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return Pairing{}, ErrNotFound
	}
	if err != nil {
		return Pairing{}, fmt.Errorf("store: pairing: %w", err)
	}
	return Pairing(p), nil
}

// PutPairing implements Store.
func (m *Mongo) PutPairing(ctx context.Context, p Pairing) (int64, error) {
	next := mpairing(p)
	next.Ver++
	if p.Ver == 0 {
		_, err := m.pairings().InsertOne(ctx, next)
		if mongo.IsDuplicateKeyError(err) {
			return 0, ErrConflict
		}
		if err != nil {
			return 0, fmt.Errorf("store: put pairing: %w", err)
		}
		return next.Ver, nil
	}
	res, err := m.pairings().ReplaceOne(ctx, bson.M{"_id": p.Code, "ver": p.Ver}, next)
	if err != nil {
		return 0, fmt.Errorf("store: put pairing: %w", err)
	}
	if res.MatchedCount == 0 {
		return 0, ErrConflict
	}
	return next.Ver, nil
}

// DeletePairing implements Store.
func (m *Mongo) DeletePairing(ctx context.Context, code string) error {
	if _, err := m.pairings().DeleteOne(ctx, bson.M{"_id": code}); err != nil {
		return fmt.Errorf("store: delete pairing: %w", err)
	}
	return nil
}

// CountPairings implements Store.
func (m *Mongo) CountPairings(ctx context.Context, now int64) (int, error) {
	n, err := m.pairings().CountDocuments(ctx, bson.M{"exp": bson.M{"$gt": now}})
	if err != nil {
		return 0, fmt.Errorf("store: count pairings: %w", err)
	}
	return int(n), nil
}

// ExpireOldestPairing implements Store.
func (m *Mongo) ExpireOldestPairing(ctx context.Context, now int64) (string, error) {
	var p mpairing
	err := m.pairings().FindOneAndUpdate(ctx,
		bson.M{"acc": bson.M{"$exists": false}, "exp": bson.M{"$gt": now}},
		bson.M{"$set": bson.M{"exp": now}, "$inc": bson.M{"ver": 1}},
		options.FindOneAndUpdate().SetSort(bson.D{{Key: "created", Value: 1}, {Key: "_id", Value: 1}}).
			SetProjection(bson.M{"_id": 1})).Decode(&p)
	if errors.Is(err, mongo.ErrNoDocuments) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: expire a pairing: %w", err)
	}
	return p.Code, nil
}

// DropPairings implements Store.
func (m *Mongo) DropPairings(ctx context.Context, now int64) error {
	if _, err := m.pairings().DeleteMany(ctx, bson.M{"exp": bson.M{"$lte": now}}); err != nil {
		return fmt.Errorf("store: drop pairings: %w", err)
	}
	return nil
}
