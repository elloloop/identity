package service

import "container/list"

// How much an in-memory tracker holds, per project and in all. Projects share
// nothing, so each gets a store of its own: a busy or hostile project filling
// its store forgets only its own entries, never another project's spent budget
// or cooldown. The number of stores is bounded too; when it is full, the store
// of the least recently active project makes room.
const (
	trackerKeysPerProject = 10_000
	trackedProjects       = 200
)

// projectStores is a boundedStore for each of a bounded number of projects.
// Like boundedStore it is not safe for concurrent use; the tracker that owns it
// holds its own lock.
type projectStores[V any] struct {
	keysPerProject int
	maxProjects    int
	stores         map[string]*projectStore[V]
	// activity is every project with a store, the most recently active first.
	activity *list.List
}

type projectStore[V any] struct {
	projectID string
	keys      *boundedStore[V]
	element   *list.Element
}

func newProjectStores[V any](keysPerProject, maxProjects int) *projectStores[V] {
	if keysPerProject <= 0 {
		keysPerProject = trackerKeysPerProject
	}
	if maxProjects <= 0 {
		maxProjects = trackedProjects
	}
	return &projectStores[V]{
		keysPerProject: keysPerProject, maxProjects: maxProjects,
		stores: make(map[string]*projectStore[V]), activity: list.New(),
	}
}

// forProject returns the project's store, making it when the project has none
// and counting the project as active now. A project with no store yet pushes
// out the least recently active project's when the stores are full.
func (p *projectStores[V]) forProject(projectID string) *boundedStore[V] {
	if st, ok := p.stores[projectID]; ok {
		p.activity.MoveToFront(st.element)
		return st.keys
	}
	for len(p.stores) >= p.maxProjects {
		idle := p.activity.Back().Value.(*projectStore[V])
		p.activity.Remove(idle.element)
		delete(p.stores, idle.projectID)
	}
	st := &projectStore[V]{projectID: projectID, keys: newBoundedStore[V](p.keysPerProject)}
	st.element = p.activity.PushFront(st)
	p.stores[projectID] = st
	return st.keys
}

// existing returns the project's store and counts the project as active, or
// nil when it has none; it makes none, so a project that only asks takes no
// room.
func (p *projectStores[V]) existing(projectID string) *boundedStore[V] {
	if st, ok := p.stores[projectID]; ok {
		p.activity.MoveToFront(st.element)
		return st.keys
	}
	return nil
}
